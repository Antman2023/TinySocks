/* Deterministic resolver, connection and accept failures without external services. */
#define _POSIX_C_SOURCE 200112L
#define CONNECT_TIMEOUT_SECONDS 1
#define MAX_RESOLVERS 2
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#endif
/* Zig's optimized builds define NDEBUG; checks must still execute. */
#undef NDEBUG
#include <assert.h>
#include <stdlib.h>

static int injected_getaddrinfo(const char *, const char *, const struct addrinfo *,
                                struct addrinfo **);
static void injected_freeaddrinfo(struct addrinfo *);
static void *injected_calloc(size_t, size_t);
static void *injected_malloc(size_t);
static void injected_free(void *);
#ifdef _WIN32
static SOCKET injected_accept(SOCKET, struct sockaddr *, int *);
static int injected_connect(SOCKET, const struct sockaddr *, int);
static int injected_close(SOCKET);
static int injected_getsockopt(SOCKET, int, int, char *, int *);
static int injected_setsockopt(SOCKET, int, int, const char *, int);
static int injected_recv(SOCKET, char *, int, int);
static int injected_send(SOCKET, const char *, int, int);
static int injected_recvfrom(SOCKET, char *, int, int, struct sockaddr *, int *);
static int injected_sendto(SOCKET, const char *, int, int, const struct sockaddr *, int);
static int injected_ioctlsocket(SOCKET, long, u_long *);
static int injected_wsa_poll(WSAPOLLFD *, ULONG, INT);
static ULONGLONG injected_tick_count(void);
static int injected_select(int, fd_set *, fd_set *, fd_set *, const struct timeval *);
static HANDLE injected_create_event(LPSECURITY_ATTRIBUTES, BOOL, BOOL, LPCSTR);
static HANDLE injected_create_thread(LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE,
                                      LPVOID, DWORD, LPDWORD);
static WSAEVENT injected_wsa_create_event(void);
static int injected_wsa_event_select(SOCKET, WSAEVENT, long);
static DWORD injected_wait_single(HANDLE, DWORD);
static DWORD injected_wait_multiple(DWORD, const HANDLE *, BOOL, DWORD);
#else
static int injected_accept(int, struct sockaddr *, socklen_t *);
static int injected_connect(int, const struct sockaddr *, socklen_t);
static int injected_close(int);
static int injected_getsockopt(int, int, int, void *, socklen_t *);
#ifdef __APPLE__
static int injected_setsockopt(int, int, int, const void *, socklen_t);
#endif
static ssize_t injected_recv(int, void *, size_t, int);
static ssize_t injected_send(int, const void *, size_t, int);
static ssize_t injected_recvfrom(int, void *, size_t, int, struct sockaddr *, socklen_t *);
static ssize_t injected_sendto(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
static int injected_ioctl(int, unsigned long, int *);
static int injected_poll(struct pollfd *, nfds_t, int);
static int injected_clock_gettime(clockid_t, struct timespec *);
static int injected_pipe(int *);
static int injected_pthread_create(pthread_t *, const pthread_attr_t *,
                                    void *(*)(void *), void *);
#endif

#define getaddrinfo injected_getaddrinfo
#define freeaddrinfo injected_freeaddrinfo
#define accept injected_accept
#define connect injected_connect
#define getsockopt injected_getsockopt
#define calloc injected_calloc
#define malloc injected_malloc
#define free injected_free
#define recv injected_recv
#define send injected_send
#define recvfrom injected_recvfrom
#define sendto injected_sendto
#if defined(_WIN32) || defined(__APPLE__)
#define setsockopt injected_setsockopt
#endif
#ifdef _WIN32
#define ioctlsocket injected_ioctlsocket
#define WSAPoll injected_wsa_poll
#define GetTickCount64 injected_tick_count
#undef CreateEvent
#define CreateEvent injected_create_event
#define CreateThread injected_create_thread
#define closesocket injected_close
#define select injected_select
#define WSACreateEvent injected_wsa_create_event
#define WSAEventSelect injected_wsa_event_select
#define WaitForSingleObject injected_wait_single
#define WaitForMultipleObjects injected_wait_multiple
#else
#define close injected_close
#define ioctl injected_ioctl
#define poll injected_poll
#define clock_gettime injected_clock_gettime
#define pipe injected_pipe
#define pthread_create injected_pthread_create
#endif
#define main tinysocks_main
#include "../tinysocks.c"
#undef main
#undef accept
#undef getaddrinfo
#undef freeaddrinfo
#undef connect
#undef getsockopt
#undef calloc
#undef malloc
#undef free
#undef recv
#undef send
#undef recvfrom
#undef sendto
#if defined(_WIN32) || defined(__APPLE__)
#undef setsockopt
#endif
#ifdef _WIN32
#undef ioctlsocket
#undef WSAPoll
#undef GetTickCount64
#undef CreateEvent
#undef CreateThread
#undef closesocket
#undef select
#undef WSACreateEvent
#undef WSAEventSelect
#undef WaitForSingleObject
#undef WaitForMultipleObjects
#else
#undef close
#undef ioctl
#undef poll
#undef clock_gettime
#undef pipe
#undef pthread_create
#endif

static int fake_dns;
static unsigned int resolutions;
static char last_dns_host[256];
#define TEST_LOOPBACK_IP UINT32_C(0x7f000001)
/* 1: slow IPv6; 2: all slow; 3: asynchronous refusal; 4: access denied. */
static int fake_connect;
static struct addrinfo connect_addresses[3];
static struct sockaddr_storage connect_endpoints[3];
static socket_t slow_sockets[CONNECT_PENDING_LIMIT];
static unsigned int slow_count, slow_closed, connect_calls, connect_waits;
static atomic_uint connect_started = ATOMIC_VAR_INIT(0);
static int connect_families[CONNECT_PENDING_LIMIT];
static atomic_int release_held_dns = ATOMIC_VAR_INIT(0);
static atomic_uint held_dns_calls = ATOMIC_VAR_INIT(0);
static atomic_uint held_dns_freed = ATOMIC_VAR_INIT(0);
static _Atomic(struct addrinfo *) held_results[MAX_RESOLVERS];
static int resolver_setup_failure;
/* Only the internal caller changes these fields, with prior jobs completed. */
static int resolver_setup_action; /* 1: expired; 2: FIN; 3: reset; 4: data + FIN. */
static socket_t resolver_setup_control = INVALID_FD, resolver_setup_peer = INVALID_FD;
static unsigned int resolver_setup_starts;
static void *resolver_setup_job;
static const char resolver_setup_payload[] = "queued setup payload";
static int resolver_entry_delay;
static unsigned int resolver_entry_advance_seconds;
static atomic_int resolver_entry_started = ATOMIC_VAR_INIT(0);
static atomic_uint resolver_entry_calls = ATOMIC_VAR_INIT(0);
static atomic_int resolver_entry_release = ATOMIC_VAR_INIT(1);
static int resolver_entry_close_action, resolver_entry_keep_blocked;
/* Private CLI mode: only the accept thread owns these failure-phase fields. */
static int fail_client_setup;
static unsigned int failed_client_allocations, failed_client_threads;
static socket_t accepted_client = INVALID_FD, failed_client = INVALID_FD;
static void *failed_client_argument;
static int check_client_rollback;
static int short_tcp_io;
/* Each client worker has its own schedule and counters, including its greeting. */
static _Thread_local struct {
    int enabled;
    unsigned int sends, receives, short_sends, limited_receives;
    unsigned int send_interrupts, send_blocks, receive_interrupts, receive_blocks;
    uint64_t sent, received;
} tcp_io;
/* The synchronous relay fixture observes only its chosen output socket. */
static _Thread_local socket_t relay_output = INVALID_FD;
static _Thread_local unsigned int relay_sends, relay_write_polls;
static _Thread_local int relay_block_first;
/* Only the chosen control socket has a continuously replenished receive queue. */
static socket_t continuous_control = INVALID_FD;
static unsigned int continuous_reads;
static int control_query_failure;
static socket_t udp_fixture_control = INVALID_FD;
static atomic_int udp_fixture_phase = ATOMIC_VAR_INIT(0);
static atomic_uint clock_advance_seconds = ATOMIC_VAR_INIT(0);
/* The observer of an expired worker still has a real-time response budget. */
static _Thread_local int observe_real_clock;
static _Atomic(socket_t) expired_poll_control = ATOMIC_VAR_INIT(INVALID_FD);
static int expire_connect_ready, expire_connect_result;
static socket_t expired_connect_socket = INVALID_FD;
/* Internal I/O fixtures run synchronously, without background workers. */
static socket_t deadline_io_socket = INVALID_FD;
static unsigned int deadline_io_recv_bytes, deadline_io_send_bytes;
static unsigned int deadline_io_advance, deadline_io_triggers, deadline_io_connects;
/* Advance only the caller after a real DNS completion notification. */
static unsigned int resolver_wait_advance, resolver_wait_triggers;
#if defined(_WIN32) || defined(__APPLE__)
static atomic_int udp_binding_failure = ATOMIC_VAR_INIT(0);
static socket_t failed_udp_binding_socket = INVALID_FD;
#endif
#ifdef _WIN32
static HANDLE failed_resolver_event;
static WSAEVENT failed_control_event;
#else
static int failed_resolver_pipe[2];
static int resolver_pipe_positive;
#endif

#ifdef _WIN32
static ULONGLONG injected_tick_count(void) {
    return GetTickCount64() + (observe_real_clock ? 0 : (ULONGLONG)atomic_load_explicit(
        &clock_advance_seconds, memory_order_relaxed)) * 1000;
}
#else
static int injected_clock_gettime(clockid_t clock, struct timespec *now) {
    int result = clock_gettime(clock, now);
    if (!result && clock == CLOCK_MONOTONIC && !observe_real_clock)
        now->tv_sec += atomic_load_explicit(&clock_advance_seconds, memory_order_relaxed);
    return result;
}
#endif

static void *injected_calloc(size_t count, size_t size) {
    if (resolver_setup_failure == 1) return NULL;
    void *result = calloc(count, size);
    int track_job = resolver_setup_action || resolver_entry_delay;
#ifndef _WIN32
    track_job = track_job || resolver_pipe_positive;
#endif
    if (track_job) resolver_setup_job = result;
    return result;
}

static void *injected_malloc(size_t size) {
    if (fail_client_setup && failed_client_allocations < 3) {
        ++failed_client_allocations;
        failed_client = accepted_client;
        check_client_rollback = 1;
        fprintf(stderr, "Fault client setup: allocation %u\n", failed_client_allocations);
        fflush(stderr);
        return NULL;
    }
    void *argument = malloc(size);
    if (fail_client_setup && failed_client_threads < 3) {
        assert(argument != NULL);
        failed_client_argument = argument;
    }
    return argument;
}

static void injected_free(void *argument) {
    if (argument && argument == failed_client_argument) failed_client_argument = NULL;
    if (argument && argument == resolver_setup_job) resolver_setup_job = NULL;
    free(argument);
}

static void finish_resolver_setup(void) {
    if (resolver_setup_action == 1) {
        atomic_store_explicit(&clock_advance_seconds, CONNECT_TIMEOUT_SECONDS + 1,
                               memory_order_relaxed);
        return;
    }
    if (resolver_setup_action == 4) {
        assert(send(resolver_setup_peer, resolver_setup_payload,
                     sizeof(resolver_setup_payload) - 1, 0) == sizeof(resolver_setup_payload) - 1);
#ifdef _WIN32
        assert(shutdown(resolver_setup_peer, SD_SEND) == 0);
#else
        assert(shutdown(resolver_setup_peer, SHUT_WR) == 0);
#endif
    } else {
        if (resolver_setup_action == 3) {
            struct linger reset = {1, 0};
            assert(setsockopt(resolver_setup_peer, SOL_SOCKET, SO_LINGER,
                               (const char *)&reset, sizeof(reset)) == 0);
        }
        close_socket(resolver_setup_peer);
        resolver_setup_peer = INVALID_FD;
    }
    assert(wait_for_io(resolver_setup_control, POLLIN, monotonic_milliseconds() + 1000));
}

static int fail_client_thread(void *argument) {
    if (!fail_client_setup || failed_client_threads >= 3) return 0;
    assert(argument == failed_client_argument);
    failed_client = *(socket_t *)argument;
    check_client_rollback = 1;
    ++failed_client_threads;
    fprintf(stderr, "Fault client setup: thread %u\n", failed_client_threads);
    fflush(stderr);
    return 1;
}

#ifdef _WIN32
static DWORD WINAPI short_io_client_thread(LPVOID argument) {
    tcp_io.enabled = 1;
    DWORD result = client_thread(argument);
#else
static void *short_io_client_thread(void *argument) {
    tcp_io.enabled = 1;
    void *result = client_thread(argument);
#endif
    fprintf(stderr, "Fault TCP IO: sent=%llu received=%llu short_sends=%u limited_receives=%u "
                    "send_interrupts=%u send_blocks=%u receive_interrupts=%u receive_blocks=%u\n",
            (unsigned long long)tcp_io.sent, (unsigned long long)tcp_io.received,
            tcp_io.short_sends, tcp_io.limited_receives,
            tcp_io.send_interrupts, tcp_io.send_blocks,
            tcp_io.receive_interrupts, tcp_io.receive_blocks);
    fflush(stderr);
    return result;
}

#ifdef _WIN32
static DWORD WINAPI delayed_resolver_entry(LPVOID argument) {
#else
static void *delayed_resolver_entry(void *argument) {
#endif
    atomic_store_explicit(&clock_advance_seconds, resolver_entry_advance_seconds,
                           memory_order_relaxed);
    atomic_store_explicit(&resolver_entry_started, 1, memory_order_release);
    while (!atomic_load_explicit(&resolver_entry_release, memory_order_acquire)) retry_pause(1);
    return resolver_thread(argument);
}

static void finish_resolver_creation(void) {
    if (!resolver_entry_close_action) return;
    resolver_setup_action = resolver_entry_close_action;
    finish_resolver_setup();
    resolver_setup_action = 0;
    if (!resolver_entry_keep_blocked)
        atomic_store_explicit(&resolver_entry_release, 1, memory_order_release);
}

#ifdef _WIN32
static HANDLE injected_create_event(LPSECURITY_ATTRIBUTES attributes, BOOL manual_reset,
                                     BOOL initial_state, LPCSTR name) {
    if (resolver_setup_failure == 2) return NULL;
    HANDLE event = CreateEventA(attributes, manual_reset, initial_state, name);
    if (resolver_setup_failure == 3) failed_resolver_event = event;
    if (event && resolver_setup_action) {
        failed_resolver_event = event;
        finish_resolver_setup();
    }
    if (event && resolver_entry_delay) failed_resolver_event = event;
    return event;
}

static HANDLE injected_create_thread(LPSECURITY_ATTRIBUTES attributes, SIZE_T stack_size,
                                      LPTHREAD_START_ROUTINE start, LPVOID argument,
                                      DWORD flags, LPDWORD thread_id) {
    if (start == client_thread && fail_client_thread(argument)) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    if (resolver_setup_failure == 3 && start == resolver_thread) return NULL;
    if (resolver_setup_action && start == resolver_thread) ++resolver_setup_starts;
    int delayed = resolver_entry_delay && start == resolver_thread;
    if (delayed) start = delayed_resolver_entry;
    if (short_tcp_io && start == client_thread) start = short_io_client_thread;
    HANDLE thread = CreateThread(attributes, stack_size, start, argument, flags, thread_id);
    if (thread && delayed) finish_resolver_creation();
    return thread;
}

static WSAEVENT injected_wsa_create_event(void) {
    if (resolver_setup_failure == 4) return WSA_INVALID_EVENT;
    WSAEVENT event = WSACreateEvent();
    if (resolver_setup_failure == 5) failed_control_event = event;
    return event;
}

static int injected_wsa_event_select(SOCKET client, WSAEVENT event, long events) {
    if (resolver_setup_failure == 5 && events) {
        WSASetLastError(WSAENOBUFS);
        return SOCKET_ERROR;
    }
    return WSAEventSelect(client, event, events);
}
#else
static int injected_pipe(int *fds) {
    if (resolver_setup_failure == 2) {
        errno = EMFILE;
        return -1;
    }
    int result = pipe(fds);
    if (result >= 0 && (resolver_setup_failure == 3 || resolver_setup_action ||
                       resolver_entry_delay || resolver_pipe_positive)) {
        failed_resolver_pipe[0] = fds[0];
        failed_resolver_pipe[1] = fds[1];
        if (resolver_setup_action) finish_resolver_setup();
    }
    if (result >= 0 && resolver_pipe_positive) {
        assert(fds[0] > 0 && fds[1] > 0);
        return fds[0];
    }
    return result;
}

static int injected_pthread_create(pthread_t *thread, const pthread_attr_t *attributes,
                                    void *(*start)(void *), void *argument) {
    if (start == client_thread && fail_client_thread(argument)) return EAGAIN;
    if (resolver_setup_failure == 3 && start == resolver_thread) return EAGAIN;
    if (resolver_setup_action && start == resolver_thread) ++resolver_setup_starts;
    int delayed = resolver_entry_delay && start == resolver_thread;
    if (delayed) start = delayed_resolver_entry;
    if (short_tcp_io && start == client_thread) start = short_io_client_thread;
    int result = pthread_create(thread, attributes, start, argument);
    if (!result && delayed) finish_resolver_creation();
    return result;
}
#endif

static void set_test_error(int error) {
#ifdef _WIN32
    WSASetLastError(error);
#else
    errno = error;
#endif
}

static void advance_after_io(socket_t fd, int count, int sending) {
    if (fd != deadline_io_socket || count <= 0) return;
    unsigned int *pending = sending ? &deadline_io_send_bytes : &deadline_io_recv_bytes;
    if (!*pending) return;
    if ((unsigned int)count < *pending) {
        *pending -= (unsigned int)count;
        return;
    }
    *pending = 0;
    ++deadline_io_triggers;
    /* The real syscall succeeded; model resuming after its caller's budget. */
    atomic_store_explicit(&clock_advance_seconds, deadline_io_advance, memory_order_relaxed);
}

#ifdef _WIN32
static int injected_recv(SOCKET fd, char *buffer, int length, int flags) {
#else
static ssize_t injected_recv(int fd, void *buffer, size_t length, int flags) {
#endif
    if (tcp_io.enabled && !flags) {
        ++tcp_io.receives;
        if (tcp_io.receives % 17 == 0) {
            ++tcp_io.receive_interrupts;
#ifdef _WIN32
            set_test_error(WSAEINTR);
#else
            set_test_error(EINTR);
#endif
            return -1;
        }
        if (tcp_io.receives % 19 == 0) {
            ++tcp_io.receive_blocks;
#ifdef _WIN32
            set_test_error(WSAEWOULDBLOCK);
#else
            set_test_error(EAGAIN);
#endif
            return -1;
        }
        static const size_t limits[] = {8191, 4093, 6151};
        size_t limited = limits[tcp_io.receives % 3];
        if (limited > (size_t)length) limited = (size_t)length;
        int n = (int)recv(fd, buffer, (int)limited, flags);
        if (n > 0) {
            tcp_io.received += (unsigned int)n;
            if (limited < (size_t)length) ++tcp_io.limited_receives;
        }
        return n;
    }
    if (fd != continuous_control) {
        int n = (int)recv(fd, buffer, length, flags);
        if (!flags) advance_after_io(fd, n, 0);
        return n;
    }
    if (!(flags & MSG_PEEK)) {
        ++continuous_reads;
        retry_pause(1);
    }
    memset(buffer, 'c', (size_t)length);
    return length;
}

#ifdef _WIN32
static int injected_send(SOCKET fd, const char *buffer, int length, int flags) {
#else
static ssize_t injected_send(int fd, const void *buffer, size_t length, int flags) {
#endif
    if (relay_output != INVALID_FD && fd == relay_output) {
        ++relay_sends;
        if (relay_sends == 1) {
            assert(relay_write_polls == 0);
            if (relay_block_first) {
#ifdef _WIN32
                set_test_error(WSAEWOULDBLOCK);
#else
                set_test_error(EAGAIN);
#endif
                return -1;
            }
        } else if (relay_block_first) {
            assert(relay_write_polls > 0);
        }
    }
    if (!tcp_io.enabled) {
        int n = (int)send(fd, buffer, length, flags);
        advance_after_io(fd, n, 1);
        return n;
    }
    ++tcp_io.sends;
    if (tcp_io.sends % 17 == 0) {
        ++tcp_io.send_interrupts;
#ifdef _WIN32
        set_test_error(WSAEINTR);
#else
        set_test_error(EINTR);
#endif
        return -1;
    }
    if (tcp_io.sends % 19 == 0) {
        ++tcp_io.send_blocks;
#ifdef _WIN32
        set_test_error(WSAEWOULDBLOCK);
#else
        set_test_error(EAGAIN);
#endif
        return -1;
    }
    static const size_t limits[] = {257, 1021, 509};
    size_t limited = limits[tcp_io.sends % 3];
    if (limited > (size_t)length) limited = (size_t)length;
    int n = (int)send(fd, buffer, (int)limited, flags);
    if (n > 0) {
        tcp_io.sent += (unsigned int)n;
        if ((size_t)n < (size_t)length) ++tcp_io.short_sends;
    }
    return n;
}

#ifdef _WIN32
static int injected_recvfrom(SOCKET fd, char *buffer, int length, int flags,
                              struct sockaddr *address, int *address_length) {
#else
static ssize_t injected_recvfrom(int fd, void *buffer, size_t length, int flags,
                                  struct sockaddr *address, socklen_t *address_length) {
#endif
    int count = (int)recvfrom(fd, buffer, length, flags, address, address_length);
    /* Empty datagrams are successful I/O as well. */
    advance_after_io(fd, count >= 0 ? 1 : -1, 0);
    return count;
}

#ifdef _WIN32
static int injected_sendto(SOCKET fd, const char *buffer, int length, int flags,
                            const struct sockaddr *address, int address_length) {
#else
static ssize_t injected_sendto(int fd, const void *buffer, size_t length, int flags,
                                const struct sockaddr *address, socklen_t address_length) {
#endif
    int count = (int)sendto(fd, buffer, length, flags, address, address_length);
    advance_after_io(fd, count >= 0 ? 1 : -1, 1);
    return count;
}

#if defined(_WIN32) || defined(__APPLE__)
#ifdef _WIN32
static int injected_setsockopt(SOCKET fd, int level, int option, const char *value, int length) {
#else
static int injected_setsockopt(int fd, int level, int option, const void *value, socklen_t length) {
#endif
#ifdef _WIN32
    const int setup_option = SO_EXCLUSIVEADDRUSE;
#else
    const int setup_option = SO_SNDBUF;
#endif
    if (level == SOL_SOCKET && option == setup_option &&
        atomic_load_explicit(&udp_binding_failure, memory_order_relaxed)) {
        int type;
        socklen_t type_length = sizeof(type);
        assert(getsockopt(fd, SOL_SOCKET, SO_TYPE, (char *)&type, &type_length) == 0);
        if (type == SOCK_DGRAM) {
            int error = atomic_exchange_explicit(&udp_binding_failure, 0, memory_order_relaxed);
            failed_udp_binding_socket = fd;
            set_test_error(error);
            return -1;
        }
    }
    return setsockopt(fd, level, option, value, length);
}
#endif

#ifdef _WIN32
static int injected_ioctlsocket(SOCKET fd, long request, u_long *pending) {
#else
static int injected_ioctl(int fd, unsigned long request, int *pending) {
#endif
    if (fd == continuous_control && request == FIONREAD) {
        if (control_query_failure) {
            int interrupted_query = control_query_failure == 2;
            if (interrupted_query) control_query_failure = 0;
#ifdef _WIN32
            set_test_error(interrupted_query ? WSAEINTR : WSAEINVAL);
#else
            set_test_error(interrupted_query ? EINTR : EIO);
#endif
            return -1;
        }
        *pending = 4096;
        return 0;
    }
#ifdef _WIN32
    return ioctlsocket(fd, request, pending);
#else
    return ioctl(fd, request, pending);
#endif
}

static int slow_socket(socket_t fd) {
    for (unsigned int i = 0; i < slow_count; ++i)
        if (slow_sockets[i] == fd) return 1;
    return 0;
}

static void injected_freeaddrinfo(struct addrinfo *addresses) {
    for (unsigned int i = 0; i < MAX_RESOLVERS; ++i)
        if (atomic_load_explicit(&held_results[i], memory_order_acquire) == addresses) {
            atomic_fetch_add_explicit(&held_dns_freed, 1, memory_order_relaxed);
            atomic_store_explicit(&held_results[i], NULL, memory_order_relaxed);
        }
    if (addresses != connect_addresses) freeaddrinfo(addresses);
}

static int injected_getaddrinfo(const char *host, const char *port,
                                const struct addrinfo *hints, struct addrinfo **result) {
    if (resolver_entry_delay)
        atomic_fetch_add_explicit(&resolver_entry_calls, 1, memory_order_relaxed);
    if (!strcmp(host, "held.test") || !strcmp(host, "reset.test")) {
        unsigned int slot = atomic_fetch_add_explicit(&held_dns_calls, 1, memory_order_relaxed);
        assert(slot < MAX_RESOLVERS);
        if (!strcmp(host, "reset.test")) {
            fprintf(stderr, "Fault DNS held: %u\n", slot);
            fflush(stderr);
        }
        while (!atomic_load_explicit(&release_held_dns, memory_order_acquire)) retry_pause(1);
        int error = getaddrinfo("127.0.0.1", port, hints, result);
        assert(error == 0);
        atomic_store_explicit(&held_results[slot], *result, memory_order_release);
        return error;
    }
    if (!strcmp(host, "slow.test")) {
        retry_pause(2000);
        return getaddrinfo("127.0.0.1", port, hints, result);
    }
    if (!strcmp(host, "delayed.test")) {
        retry_pause(600);
        return getaddrinfo("127.0.0.1", port, hints, result);
    }
    if (fake_connect && !strcmp(host, "fallback.test")) {
        *result = connect_addresses;
        return 0;
    }
    if (fake_connect && !strcmp(host, "slow-fallback.test")) {
        retry_pause(600);
        *result = connect_addresses;
        return 0;
    }
    if (!strcmp(host, "CacheCase.Test") || !strcmp(host, "cachecase.test") ||
        !strcmp(host, "CACHECASE.TEST"))
        return getaddrinfo("127.0.0.1", port, hints, result);
    if (!fake_dns) return getaddrinfo(host, port, hints, result);
    ++resolutions;
    strcpy(last_dns_host, host);
    if (!strcmp(host, "missing.test") || !strcmp(host, "MISSING.TEST")) return EAI_NONAME;
    return getaddrinfo((!strcmp(host, "broadcast.test") || !strcmp(host, "BROADCAST.TEST"))
                       ? "255.255.255.255" : "127.0.0.1",
                       port, hints, result);
}

#ifdef _WIN32
static int injected_connect(SOCKET fd, const struct sockaddr *address, int length) {
#else
static int injected_connect(int fd, const struct sockaddr *address, socklen_t length) {
#endif
    if (deadline_io_socket != INVALID_FD) ++deadline_io_connects;
    if (!fake_connect) return connect(fd, address, length);
    assert(connect_calls < CONNECT_PENDING_LIMIT);
    connect_families[connect_calls++] = address->sa_family;
    atomic_store_explicit(&connect_started, connect_calls, memory_order_release);
    if (fake_connect == 4) {
#ifdef _WIN32
        set_test_error(WSAEACCES);
#else
        set_test_error(EACCES);
#endif
        return -1;
    }
    if (fake_connect != 1 || address->sa_family == AF_INET6 ||
        ((const struct sockaddr_in *)address)->sin_addr.s_addr != htonl(TEST_LOOPBACK_IP)) {
        slow_sockets[slow_count++] = fd;
#ifdef _WIN32
        set_test_error(WSAEWOULDBLOCK);
#else
        set_test_error(EINPROGRESS);
#endif
        return -1;
    }
    int result = connect(fd, address, length);
    if (expire_connect_ready || expire_connect_result) expired_connect_socket = fd;
    /* Even a provider completing immediately must exercise the chosen wait boundary. */
    if (!result && (expire_connect_ready || expire_connect_result)) {
#ifdef _WIN32
        set_test_error(WSAEWOULDBLOCK);
#else
        set_test_error(EINPROGRESS);
#endif
        return -1;
    }
    return result;
}

#ifdef _WIN32
static int injected_close(SOCKET fd) {
#else
static int injected_close(int fd) {
#endif
#ifndef _WIN32
    /* Resolver workers close pipes without touching the main test's socket state. */
    int type;
    socklen_t length = sizeof(type);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) != 0) return close(fd);
#endif
    if (fake_connect && slow_socket(fd)) {
        ++slow_closed;
        for (unsigned int i = 0; i < slow_count; ++i)
            if (slow_sockets[i] == fd) slow_sockets[i] = INVALID_FD;
    }
    return close_socket(fd);
}

#ifdef _WIN32
static int injected_getsockopt(SOCKET fd, int level, int option, char *value, int *length) {
#else
static int injected_getsockopt(int fd, int level, int option, void *value, socklen_t *length) {
#endif
#ifdef __APPLE__
    int setup_error = atomic_load_explicit(&udp_binding_failure, memory_order_relaxed);
    if (setup_error && level == SOL_SOCKET && option == SO_SNDBUF) {
        int type;
        socklen_t type_length = sizeof(type);
        assert(getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_length) == 0);
        if (type == SOCK_DGRAM) {
            if (setup_error < 0) {
                atomic_store_explicit(&udp_binding_failure, 0, memory_order_relaxed);
                failed_udp_binding_socket = fd;
                errno = -setup_error;
                return -1;
            }
            /* Exercise configuration failure even on hosts with larger defaults. */
            assert(*length >= sizeof(int));
            *(int *)value = 1024;
            *length = sizeof(int);
            return 0;
        }
    }
#endif
    if (fake_connect == 3 && slow_socket(fd) && level == SOL_SOCKET && option == SO_ERROR) {
#ifdef _WIN32
        *(int *)value = WSAECONNREFUSED;
#else
        *(int *)value = ECONNREFUSED;
#endif
        *length = sizeof(int);
        return 0;
    }
    int result = getsockopt(fd, level, option, value, length);
    if (!result && expire_connect_result && fake_connect == 1 && !slow_socket(fd) &&
        level == SOL_SOCKET && option == SO_ERROR && *(int *)value == 0) {
        expire_connect_result = 0;
        atomic_store_explicit(&clock_advance_seconds, CONNECT_TIMEOUT_SECONDS + 1,
                              memory_order_relaxed);
    }
    return result;
}

/* Model a process resuming after its deadline, with real data already ready. */
static void expire_poll_result(pollfd_t *fds, size_t count, int ready) {
    if (ready <= 0) return;
    socket_t control = atomic_load_explicit(&expired_poll_control, memory_order_acquire);
    if (control == INVALID_FD) return;
    for (size_t i = 0; i < count; ++i) {
        if (fds[i].fd == control && atomic_compare_exchange_strong_explicit(
                &expired_poll_control, &control, INVALID_FD,
                memory_order_acq_rel, memory_order_acquire)) {
            atomic_store_explicit(&clock_advance_seconds, IDLE_TIMEOUT_SECONDS + 1,
                                  memory_order_relaxed);
            return;
        }
    }
}

static void advance_after_resolver_wait(void) {
    if (!resolver_wait_advance) return;
    atomic_store_explicit(&clock_advance_seconds, resolver_wait_advance, memory_order_relaxed);
    resolver_wait_advance = 0;
    ++resolver_wait_triggers;
}

#ifdef _WIN32
static DWORD injected_wait_single(HANDLE event, DWORD timeout) {
    DWORD ready = WaitForSingleObject(event, timeout);
    if (ready == WAIT_OBJECT_0) advance_after_resolver_wait();
    return ready;
}

static DWORD injected_wait_multiple(DWORD count, const HANDLE *events, BOOL all, DWORD timeout) {
    DWORD ready = WaitForMultipleObjects(count, events, all, timeout);
    if (ready == WAIT_OBJECT_0) advance_after_resolver_wait();
    return ready;
}
#endif

static int expire_connect_wait(int ready) {
    if (ready > 0 && expire_connect_ready) {
        expire_connect_ready = 0;
        atomic_store_explicit(&clock_advance_seconds, CONNECT_TIMEOUT_SECONDS + 1,
                              memory_order_relaxed);
    }
    return ready;
}

static void before_poll(pollfd_t *fds, size_t count) {
    if (relay_output != INVALID_FD)
        for (size_t i = 0; i < count; ++i)
            if (fds[i].fd == relay_output && (fds[i].events & POLLOUT)) ++relay_write_polls;
    /* Hold the association's first poll until real TCP and UDP input are both queued. */
    if (count < 2 || fds[0].fd != udp_fixture_control ||
        atomic_load_explicit(&udp_fixture_phase, memory_order_acquire) == 2) return;
    uint64_t deadline_ms = monotonic_milliseconds() + 2000;
    while (!atomic_load_explicit(&udp_fixture_phase, memory_order_acquire)) {
        assert(remaining_milliseconds(deadline_ms));
        retry_pause(1);
    }
    assert(wait_for_io(fds[1].fd, POLLIN, deadline_ms));
    atomic_store_explicit(&udp_fixture_phase, 2, memory_order_release);
}

#ifdef _WIN32
static int injected_wsa_poll(WSAPOLLFD *fds, ULONG count, INT timeout) {
    before_poll(fds, count);
    int ready = WSAPoll(fds, count, timeout);
    expire_poll_result(fds, count, ready);
    return ready;
}

static int injected_select(int ignored, fd_set *readable, fd_set *writable,
                            fd_set *failed, const struct timeval *timeout) {
    if (!fake_connect) return select(ignored, readable, writable, failed, timeout);
    ++connect_waits;
    if (fake_connect == 3) {
        FD_ZERO(failed);
        return (int)writable->fd_count;
    }
    for (unsigned int i = 0; i < slow_count; ++i) {
        FD_CLR(slow_sockets[i], writable);
        FD_CLR(slow_sockets[i], failed);
    }
    if (writable->fd_count || failed->fd_count)
        return expire_connect_wait(select(ignored, readable, writable, failed, timeout));
    retry_pause((int)(timeout->tv_sec * 1000 + timeout->tv_usec / 1000));
    return 0;
}
#else
static int injected_poll(struct pollfd *fds, nfds_t count, int timeout) {
    before_poll(fds, count);
    if (!fake_connect) {
        int ready = poll(fds, count, timeout);
        if (ready > 0 && (fds[0].revents & POLLIN)) advance_after_resolver_wait();
        expire_poll_result(fds, count, ready);
        return ready;
    }
    ++connect_waits;
    struct pollfd visible[CONNECT_PENDING_LIMIT];
    assert(count <= CONNECT_PENDING_LIMIT);
    int forced = 0;
    for (nfds_t i = 0; i < count; ++i) {
        visible[i] = fds[i];
        if (slow_socket(visible[i].fd)) {
            visible[i].fd = -1;
            if (fake_connect == 3) ++forced;
        }
    }
    /* Real read descriptors, including resolver pipes, keep their actual readiness. */
    int ready = poll(visible, count, forced ? 0 : timeout);
    if (ready < 0) return ready;
    for (nfds_t i = 0; i < count; ++i)
        fds[i].revents = fake_connect == 3 && slow_socket(fds[i].fd) ?
                          POLLOUT : visible[i].revents;
    /* DNS notification pipes also use poll; advance only a connection wait. */
    for (nfds_t i = 0; i < count; ++i)
        if (fds[i].events & POLLOUT) return expire_connect_wait(ready + forced);
    return ready + forced;
}
#endif

/* Exercise the real accept loop, including its resource-pressure pause. */
#ifdef _WIN32
static SOCKET injected_accept(SOCKET listener, struct sockaddr *address, int *length) {
    static const int errors[] = {WSAECONNABORTED, WSAECONNRESET, WSAENOBUFS};
#else
static int injected_accept(int listener, struct sockaddr *address, socklen_t *length) {
    static const int errors[] = {ECONNABORTED, ENOBUFS, EMFILE,
#ifdef __linux__
                                 EPROTO, EHOSTUNREACH,
#endif
    };
#endif
    static unsigned int calls;
    if (check_client_rollback) {
        assert(atomic_load_explicit(&active_clients, memory_order_relaxed) == 0);
        assert(failed_client_argument == NULL);
        assert(failed_client != INVALID_FD);
        int type;
#ifdef _WIN32
        int size = sizeof(type);
        assert(getsockopt(failed_client, SOL_SOCKET, SO_TYPE, (char *)&type, &size) == SOCKET_ERROR);
        assert(WSAGetLastError() == WSAENOTSOCK);
#else
        socklen_t size = sizeof(type);
        assert(getsockopt(failed_client, SOL_SOCKET, SO_TYPE, &type, &size) == -1);
        assert(errno == EBADF);
#endif
        failed_client = INVALID_FD;
        check_client_rollback = 0;
        if (failed_client_threads == 3) {
            fputs("Fault client setup: recovered\n", stderr);
            fflush(stderr);
        }
    }
    if (!fail_client_setup && calls < sizeof(errors) / sizeof(errors[0])) {
        int error = errors[calls++];
#ifdef _WIN32
        WSASetLastError(error);
#else
        errno = error;
#endif
        return INVALID_FD;
    }
    socket_t client = accept(listener, address, length);
    if (fail_client_setup) accepted_client = client;
    return client;
}

static int domain_request(const char *host, unsigned short port, socket_t *ipv4,
                           socket_t *ipv6, struct udp_destination *destinations,
                           struct udp_dns_entry *cache) {
    unsigned char packet[262] = {0, 0, 0, 3};
    size_t length = strlen(host);
    assert(length > 0 && length <= 255);
    packet[4] = (unsigned char)length;
    memcpy(packet + 5, host, length);
    packet[5 + length] = (unsigned char)(port >> 8);
    packet[6 + length] = (unsigned char)port;
    return forward_udp_request(packet, length + 7, ipv4, ipv6, destinations, cache,
                                monotonic_milliseconds() + CONNECT_TIMEOUT_SECONDS * 1000,
                                INVALID_FD);
}

static struct udp_dns_entry *cached_entry(struct udp_dns_entry *cache, const char *host) {
    for (unsigned int i = 0; i < UDP_DNS_CACHE_LIMIT; ++i)
        if (cache[i].expires_at_ms > monotonic_milliseconds() &&
            !strcmp(cache[i].host, host)) return &cache[i];
    fprintf(stderr, "Expected live UDP DNS cache entry: %s\n", host);
    assert(0 && "expected a live cache entry");
    return NULL;
}

static void test_dns_cache(void) {
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    socket_t target = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    assert(target != INVALID_FD);
    struct sockaddr_in local = {0};
    local.sin_family = AF_INET;
    assert(inet_pton(AF_INET, "127.0.0.1", &local.sin_addr) == 1);
    assert(bind(target, (struct sockaddr *)&local, sizeof(local)) == 0);
    socklen_t length = sizeof(local);
    assert(getsockname(target, (struct sockaddr *)&local, &length) == 0);
    unsigned short port = ntohs(local.sin_port);
    socket_t second = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    assert(second != INVALID_FD);
    struct sockaddr_in other = local;
    other.sin_port = 0;
    assert(bind(second, (struct sockaddr *)&other, sizeof(other)) == 0);
    assert(getsockname(second, (struct sockaddr *)&other, &length) == 0);
    unsigned short other_port = ntohs(other.sin_port);
    socket_t ipv4 = INVALID_FD, ipv6 = INVALID_FD;
    struct udp_destination destinations[UDP_DESTINATION_LIMIT] = {0};
    struct udp_dns_entry cache[UDP_DNS_CACHE_LIMIT] = {0};
    fake_dns = 1;

    const char *fallback_hosts[] = {
        "127.1", "2130706433", "0177.0.0.1", "0x7f.0.0.1", "127.000.000.001",
        "::ffff:127.0.0.01", "::ffff:127.1", "::ffff:2130706433", "[::1]",
        "fe80::1%1", "localhost", "", "127.0.0.256", "127.0.0.1.", "127.0.0.1 "
    };
    struct sockaddr_storage untouched, parsed;
    memset(&untouched, 0xa5, sizeof(untouched));
    for (unsigned int i = 0; i < sizeof(fallback_hosts) / sizeof(fallback_hosts[0]); ++i) {
        parsed = untouched;
        int numeric = parse_numeric_host(fallback_hosts[i], &parsed);
        if (numeric) fprintf(stderr, "Unexpected literal conversion: %s\n", fallback_hosts[i]);
        assert(!numeric);
        assert(memcmp(&parsed, &untouched, sizeof(parsed)) == 0);
    }
    assert(parse_numeric_host("0000:0000:0000:0000:0000:0000:0000:0001", &parsed));
    const unsigned char loopback[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    assert(parsed.ss_family == AF_INET6);
    assert(memcmp(&((struct sockaddr_in6 *)&parsed)->sin6_addr, loopback, 16) == 0);
    assert(((struct sockaddr_in6 *)&parsed)->sin6_port == 0);
    assert(((struct sockaddr_in6 *)&parsed)->sin6_scope_id == 0);
    const char *literals[] = {"127.0.0.1", "::ffff:127.0.0.1", "::FFFF:127.0.0.1"};
    for (unsigned int i = 0; i < 100; ++i)
        assert(domain_request(literals[i % 3], port, &ipv4, &ipv6, destinations, cache));
    assert(resolutions == 0);
    for (unsigned int i = 0; i < UDP_DNS_CACHE_LIMIT; ++i)
        assert(cache[i].expires_at_ms == 0);

    assert(domain_request("cached.test", port, &ipv4, &ipv6, destinations, cache));
    uint64_t expiry = cached_entry(cache, "cached.test")->expires_at_ms;
    for (unsigned int i = 1; i < 100; ++i) {
        char variant[] = "cached.test";
        for (unsigned int bit = 0; bit < 4; ++bit)
            if (i & (1u << bit)) variant[bit] = (char)(variant[bit] - ('a' - 'A'));
        assert(domain_request(variant, port, &ipv4, &ipv6, destinations, cache));
    }
    assert(resolutions == 1);
    assert(!strcmp(last_dns_host, "cached.test"));
    assert(cached_entry(cache, "cached.test")->expires_at_ms == expiry);
    unsigned int live_entries = 0;
    for (unsigned int i = 0; i < UDP_DNS_CACHE_LIMIT; ++i)
        if (cache[i].expires_at_ms) ++live_entries;
    assert(live_entries == 1);
    /* Ports are applied to cached IPs, not retained from the first request. */
    assert(domain_request("CACHED.TEST", other_port,
                          &ipv4, &ipv6, destinations, cache));
    assert(resolutions == 1);
    assert(address_port(&cache[0].address) == port);
    struct sockaddr_storage second_endpoint = {0};
    memcpy(&second_endpoint, &other, sizeof(other));
    assert(known_udp_destination(destinations, &second_endpoint));

    /* Expiry is absolute: repeated packets do not extend cached DNS lifetime. */
    cached_entry(cache, "cached.test")->expires_at_ms = monotonic_milliseconds() - 1;
    assert(domain_request("CACHED.TEST", port, &ipv4, &ipv6, destinations, cache));
    assert(resolutions == 2);
    assert(!strcmp(last_dns_host, "CACHED.TEST"));

    /* A failed cached send re-resolves instead of pinning an unusable IP. */
    ((struct sockaddr_in *)&cached_entry(cache, "CACHED.TEST")->address)->sin_addr.s_addr =
        htonl(INADDR_BROADCAST);
    assert(domain_request("cached.test", port, &ipv4, &ipv6, destinations, cache));
    assert(resolutions == 3);
    assert(((struct sockaddr_in *)&cached_entry(cache, "cached.test")->address)->sin_addr.s_addr ==
           local.sin_addr.s_addr);

    const char *missing[] = {"missing.test", "MISSING.TEST"};
    for (int i = 0; i < 2; ++i)
        assert(!domain_request(missing[i], port, &ipv4, &ipv6, destinations, cache));
    assert(resolutions == 5); /* Failed lookups are not cached. */
    const char *broadcast[] = {"broadcast.test", "BROADCAST.TEST"};
    for (int i = 0; i < 2; ++i)
        assert(!domain_request(broadcast[i], port, &ipv4, &ipv6, destinations, cache));
    assert(resolutions == 7); /* Failed sends are not cached either. */

    cached_entry(cache, "cached.test")->expires_at_ms = monotonic_milliseconds() + 9000;
    for (unsigned int i = 0; i < UDP_DNS_CACHE_LIMIT; ++i) {
        char host[32];
        snprintf(host, sizeof(host), "host-%u.test", i);
        assert(domain_request(host, port, &ipv4, &ipv6, destinations, cache));
        /* Make replacement order independent of timer resolution. */
        for (unsigned int j = 0; j < UDP_DNS_CACHE_LIMIT; ++j)
            if (!strcmp(cache[j].host, host))
                cache[j].expires_at_ms = monotonic_milliseconds() + 10000 + i;
    }
    unsigned int before = resolutions;
    assert(domain_request("cached.test", port, &ipv4, &ipv6, destinations, cache));
    assert(resolutions == before + 1); /* The bounded cache evicted this host. */
    before = resolutions;
    assert(domain_request("127.1", port, &ipv4, &ipv6, destinations, cache));
    assert(resolutions == before + 1); /* Legacy forms still use the system resolver. */

    /* Only ordinary DNS spellings share case variants. Keep resolver-specific
       syntax, non-ASCII bytes and relative/absolute names distinct. */
    const struct {
        const char *first, *second;
        unsigned int expected_resolutions;
    } names[] = {
        {"XN--Cache.Test", "xn--cache.test", 1},
        {"_Cache._UDP.Test", "_cache._udp.test", 1},
        {"Case.Test.", "case.test.", 1},
        {"LocalHost", "localhost", 1},
        {"Case.Test.", "case.test", 2},
        {"fe80::1%eth0", "fe80::1%ETH0", 2},
        {"\\Case.Test", "\\case.test", 2},
        {"Case-\xc4.Test", "case-\xc4.test", 2},
        {"\xc4.Test", "\xe4.test", 2},
        {"Case Test", "case test", 2},
        {"[Case]", "[case]", 2}
    };
    for (unsigned int i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        memset(cache, 0, sizeof(cache));
        before = resolutions;
        assert(domain_request(names[i].first, port, &ipv4, &ipv6, destinations, cache));
        assert(!strcmp(last_dns_host, names[i].first)); /* Never rewrite resolver input. */
        expiry = cached_entry(cache, names[i].first)->expires_at_ms;
        assert(domain_request(names[i].second, other_port,
                              &ipv4, &ipv6, destinations, cache));
        assert(resolutions == before + names[i].expected_resolutions);
        assert(cached_entry(cache, names[i].first)->expires_at_ms == expiry);
        if (names[i].expected_resolutions == 2)
            assert(!strcmp(last_dns_host, names[i].second));
        assert(domain_request(names[i].second, port, &ipv4, &ipv6, destinations, cache));
        assert(resolutions == before + names[i].expected_resolutions);
    }

    close_socket(target);
    close_socket(second);
    close_socket(ipv4);
    if (ipv6 != INVALID_FD) close_socket(ipv6);
#ifdef _WIN32
    WSACleanup();
#endif
}

static void reset_connect_test(int mode) {
    fake_connect = mode;
    slow_count = slow_closed = connect_calls = connect_waits = 0;
    atomic_store_explicit(&connect_started, 0, memory_order_relaxed);
}

static void wait_for_resolvers(void) {
    uint64_t deadline_ms = monotonic_milliseconds() + 1000;
    while (atomic_load_explicit(&active_resolvers, memory_order_acquire)) {
        assert(remaining_milliseconds(deadline_ms));
        retry_pause(1);
    }
}

static void reset_held_dns(void) {
    wait_for_resolvers();
    atomic_store_explicit(&held_dns_calls, 0, memory_order_relaxed);
    atomic_store_explicit(&held_dns_freed, 0, memory_order_relaxed);
    atomic_store_explicit(&release_held_dns, 0, memory_order_relaxed);
    for (unsigned int i = 0; i < MAX_RESOLVERS; ++i)
        assert(atomic_load_explicit(&held_results[i], memory_order_relaxed) == NULL);
}

struct destination_fixture {
    socket_t targets[UDP_DESTINATION_LIMIT + 1];
    struct sockaddr_storage addresses[UDP_DESTINATION_LIMIT + 1];
    socket_t outbound, association, receiver;
    struct sockaddr_storage outbound_address, receiver_address;
    struct udp_destination destinations[UDP_DESTINATION_LIMIT];
    unsigned char packet[UDP_BUFFER_SIZE];
};

static void grant_udp_destination(struct destination_fixture *fixture, unsigned int index) {
    socket_t ipv6 = INVALID_FD;
    assert(send_udp_request((const unsigned char *)"ask", 3, &fixture->addresses[index],
                            &fixture->outbound, &ipv6, fixture->destinations,
                            monotonic_milliseconds() + 1000));
    assert(ipv6 == INVALID_FD);
    assert(wait_for_io(fixture->targets[index], POLLIN, monotonic_milliseconds() + 1000));
    char received[8];
    socklen_t length = sizeof(fixture->outbound_address);
    assert(recvfrom(fixture->targets[index], received, sizeof(received), 0,
                     (struct sockaddr *)&fixture->outbound_address, &length) == 3);
    assert(!memcmp(received, "ask", 3));
}

static int receive_udp_destination_reply(struct destination_fixture *fixture,
                                          unsigned int index) {
    unsigned char payload[2] = {(unsigned char)index, 0xa5};
    assert(sendto(fixture->targets[index], (const char *)payload, sizeof(payload), 0,
                   (const struct sockaddr *)&fixture->outbound_address,
                   address_length(&fixture->outbound_address)) == sizeof(payload));
    assert(wait_for_io(fixture->outbound, POLLIN, monotonic_milliseconds() + 1000));
    int forwarded = forward_udp_reply(fixture->outbound, fixture->association,
                                       &fixture->receiver_address, fixture->packet,
                                       fixture->destinations, monotonic_milliseconds() + 1000);
    if (!forwarded) {
        assert(!wait_for_io(fixture->receiver, POLLIN, monotonic_milliseconds() + 10));
        return 0;
    }
    assert(wait_for_io(fixture->receiver, POLLIN, monotonic_milliseconds() + 1000));
    unsigned char received[32];
    assert(recvfrom(fixture->receiver, (char *)received, sizeof(received), 0, NULL, NULL) == 12);
    const struct sockaddr_in *source = (const struct sockaddr_in *)&fixture->addresses[index];
    const unsigned char header[] = {0, 0, 0, 1};
    assert(!memcmp(received, header, sizeof(header)));
    assert(!memcmp(received + 4, &source->sin_addr, 4));
    assert(!memcmp(received + 8, &source->sin_port, 2));
    assert(!memcmp(received + 10, payload, sizeof(payload)));
    return 1;
}

static void test_udp_destination_lifetime(void) {
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    wait_for_resolvers(); /* Advance only this fixture's clock, with no DNS workers. */
    struct destination_fixture *fixture = calloc(1, sizeof(*fixture));
    assert(fixture != NULL);
    fixture->outbound = INVALID_FD;
    struct sockaddr_in local = {0};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(TEST_LOOPBACK_IP);
    for (unsigned int i = 0; i <= UDP_DESTINATION_LIMIT; ++i) {
        fixture->targets[i] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        assert(fixture->targets[i] != INVALID_FD);
        assert(bind(fixture->targets[i], (struct sockaddr *)&local, sizeof(local)) == 0);
        socklen_t length = sizeof(fixture->addresses[i]);
        assert(getsockname(fixture->targets[i], (struct sockaddr *)&fixture->addresses[i],
                            &length) == 0);
    }
    fixture->association = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    fixture->receiver = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    assert(fixture->association != INVALID_FD && fixture->receiver != INVALID_FD);
    assert(bind(fixture->association, (struct sockaddr *)&local, sizeof(local)) == 0);
    assert(bind(fixture->receiver, (struct sockaddr *)&local, sizeof(local)) == 0);
    socklen_t length = sizeof(fixture->receiver_address);
    assert(getsockname(fixture->receiver, (struct sockaddr *)&fixture->receiver_address,
                        &length) == 0);

    grant_udp_destination(fixture, 0);
    assert(receive_udp_destination_reply(fixture, 0));
    assert(!receive_udp_destination_reply(fixture, 1)); /* Same IP, unvisited port. */
    atomic_store_explicit(&clock_advance_seconds, UDP_DESTINATION_TTL_SECONDS / 2,
                           memory_order_relaxed);
    assert(receive_udp_destination_reply(fixture, 0));
    atomic_store_explicit(&clock_advance_seconds, UDP_DESTINATION_TTL_SECONDS + 1,
                           memory_order_relaxed);
    /* A rejected send cannot renew access; receiving replies cannot renew it either. */
    unsigned char *oversized = calloc(70000, 1);
    assert(oversized != NULL);
    socket_t ipv6 = INVALID_FD;
    assert(!send_udp_request(oversized, 70000, &fixture->addresses[0],
                             &fixture->outbound, &ipv6, fixture->destinations,
                             monotonic_milliseconds() + 1000));
    assert(!receive_udp_destination_reply(fixture, 0));
    grant_udp_destination(fixture, 0);
    assert(receive_udp_destination_reply(fixture, 0));
    atomic_store_explicit(&clock_advance_seconds,
                           UDP_DESTINATION_TTL_SECONDS + UDP_DESTINATION_TTL_SECONDS / 2,
                           memory_order_relaxed);
    grant_udp_destination(fixture, 0); /* A successful request renews a still-live grant. */
    atomic_store_explicit(&clock_advance_seconds, 2 * UDP_DESTINATION_TTL_SECONDS + 1,
                           memory_order_relaxed);
    assert(receive_udp_destination_reply(fixture, 0));
    assert(!send_udp_request(oversized, 70000, &fixture->addresses[0],
                             &fixture->outbound, &ipv6, fixture->destinations,
                             monotonic_milliseconds() + 1000));
    free(oversized);
    atomic_store_explicit(&clock_advance_seconds,
                           2 * UDP_DESTINATION_TTL_SECONDS + UDP_DESTINATION_TTL_SECONDS / 2 + 1,
                           memory_order_relaxed);
    assert(!receive_udp_destination_reply(fixture, 0));

    atomic_store_explicit(&clock_advance_seconds, 0, memory_order_relaxed);
    memset(fixture->destinations, 0, sizeof(fixture->destinations));
    grant_udp_destination(fixture, 0);
    atomic_store_explicit(&clock_advance_seconds, 1, memory_order_relaxed);
    for (unsigned int i = 1; i < UDP_DESTINATION_LIMIT; ++i) grant_udp_destination(fixture, i);
    atomic_store_explicit(&clock_advance_seconds, 2, memory_order_relaxed);
    grant_udp_destination(fixture, UDP_DESTINATION_LIMIT - 1);
    /* Refresh a target other than the oldest; it must not evict or duplicate a grant. */
    for (unsigned int i = 0; i < UDP_DESTINATION_LIMIT; ++i)
        assert(receive_udp_destination_reply(fixture, i));
    assert(!receive_udp_destination_reply(fixture, UDP_DESTINATION_LIMIT));
    atomic_store_explicit(&clock_advance_seconds, 3, memory_order_relaxed);
    grant_udp_destination(fixture, UDP_DESTINATION_LIMIT);
    assert(receive_udp_destination_reply(fixture, UDP_DESTINATION_LIMIT - 1));
    assert(receive_udp_destination_reply(fixture, UDP_DESTINATION_LIMIT));
    unsigned int survivors = 2;
    for (unsigned int i = 0; i < UDP_DESTINATION_LIMIT - 1; ++i)
        survivors += receive_udp_destination_reply(fixture, i);
    assert(survivors == UDP_DESTINATION_LIMIT);

    struct sockaddr_storage scoped;
    assert(parse_numeric_host("fe80::1", &scoped));
    struct sockaddr_in6 *ipv6_address = (struct sockaddr_in6 *)&scoped;
    ipv6_address->sin6_port = htons(1234);
    ipv6_address->sin6_scope_id = 1;
    remember_udp_destination(fixture->destinations, &scoped, monotonic_milliseconds());
    assert(known_udp_destination(fixture->destinations, &scoped));
    ipv6_address->sin6_flowinfo = htonl(1);
    assert(known_udp_destination(fixture->destinations, &scoped));
    ipv6_address->sin6_scope_id = 2;
    assert(!known_udp_destination(fixture->destinations, &scoped));

    for (unsigned int i = 0; i <= UDP_DESTINATION_LIMIT; ++i) close_socket(fixture->targets[i]);
    close_socket(fixture->outbound);
    close_socket(fixture->association);
    close_socket(fixture->receiver);
    free(fixture);
    atomic_store_explicit(&clock_advance_seconds, 0, memory_order_relaxed);
#ifdef _WIN32
    WSACleanup();
#endif
    puts("UDP destination checks passed (real replies, ports, IPv6 scope, TTL, failed sends, refresh, capacity eviction).");
}

static void control_pair(socket_t pair[2]) {
    socket_t listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    assert(listener != INVALID_FD);
    struct sockaddr_in local = {0};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(TEST_LOOPBACK_IP);
    assert(bind(listener, (struct sockaddr *)&local, sizeof(local)) == 0);
    assert(listen(listener, 1) == 0);
    socklen_t length = sizeof(local);
    assert(getsockname(listener, (struct sockaddr *)&local, &length) == 0);
    pair[1] = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    assert(pair[1] != INVALID_FD);
    assert(connect(pair[1], (struct sockaddr *)&local, sizeof(local)) == 0);
    pair[0] = accept(listener, NULL, NULL);
    assert(pair[0] != INVALID_FD && set_nonblocking(pair[0], 1));
    close_socket(listener);
}

static void test_reply_without_bound_endpoint(void) {
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    socket_t control[2];
    control_pair(control);
    assert(set_nonblocking(control[1], 1));
    assert(!send_reply(control[0], 0, INVALID_FD));
    const unsigned char expected[10] = {5, 1, 0, 1};
    unsigned char reply[sizeof(expected)];
    assert(recv_all(control[1], reply, sizeof(reply), monotonic_milliseconds() + 1000));
    assert(!memcmp(reply, expected, sizeof(reply)));
    close_socket(control[0]);
    close_socket(control[1]);
#ifdef _WIN32
    WSACleanup();
#endif
}

static void test_udp_completion_deadlines(void) {
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    wait_for_resolvers();
    struct destination_fixture *fixture = calloc(1, sizeof(*fixture));
    assert(fixture != NULL);
    socket_t *sockets[] = {&fixture->targets[0], &fixture->outbound,
                           &fixture->association, &fixture->receiver};
    struct sockaddr_storage *addresses[] = {&fixture->addresses[0], &fixture->outbound_address,
                                             NULL, &fixture->receiver_address};
    struct sockaddr_in local = {0};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(TEST_LOOPBACK_IP);
    for (unsigned int i = 0; i < 4; ++i) {
        *sockets[i] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        assert(*sockets[i] != INVALID_FD);
        assert(bind(*sockets[i], (struct sockaddr *)&local, sizeof(local)) == 0);
        assert(set_nonblocking(*sockets[i], 1));
        if (addresses[i]) {
            socklen_t length = sizeof(*addresses[i]);
            assert(getsockname(*sockets[i], (struct sockaddr *)addresses[i], &length) == 0);
        }
    }
    unsigned short port = address_port(&fixture->addresses[0]);
    int previous_fake_dns = fake_dns;
    fake_dns = 1;
    for (int mode = 0; mode < 3; ++mode) { /* Numeric, fresh DNS, cached DNS. */
        for (int expired = 0; expired <= 1; ++expired) {
            struct udp_dns_entry cache[UDP_DNS_CACHE_LIMIT] = {0};
            socket_t ipv6 = INVALID_FD;
            char received[8];
            if (mode == 2) {
                assert(domain_request("cached.test", port, &fixture->outbound, &ipv6,
                                       fixture->destinations, cache));
                assert(wait_for_io(fixture->targets[0], POLLIN, monotonic_milliseconds() + 1000));
                assert(recvfrom(fixture->targets[0], received, sizeof(received), 0, NULL, NULL) == 0);
            }
            memset(fixture->destinations, 0, sizeof(fixture->destinations));
            deadline_io_socket = fixture->outbound;
            deadline_io_send_bytes = 1; /* Also advance after an empty datagram. */
            deadline_io_recv_bytes = deadline_io_triggers = 0;
            deadline_io_advance = expired ? IDLE_TIMEOUT_SECONDS + 1 : 0;
            unsigned int before = resolutions;
            int result = domain_request(mode ? "cached.test" : "127.0.0.1", port,
                                         &fixture->outbound, &ipv6, fixture->destinations, cache);
            deadline_io_socket = INVALID_FD;
            assert(deadline_io_triggers == 1 && result == !expired);
            assert(resolutions == before + (mode == 1));
            for (unsigned int i = 0; i < UDP_DESTINATION_LIMIT; ++i)
                assert((fixture->destinations[i].expires_at_ms != 0) == (!expired && i == 0));
            if (mode == 1 && expired)
                for (unsigned int i = 0; i < UDP_DNS_CACHE_LIMIT; ++i)
                    assert(cache[i].expires_at_ms == 0);
            atomic_store_explicit(&clock_advance_seconds, 0, memory_order_relaxed);
            /* The syscall already sent these bytes; timeout cannot retract them. */
            assert(wait_for_io(fixture->targets[0], POLLIN, monotonic_milliseconds() + 1000));
            assert(recvfrom(fixture->targets[0], received, sizeof(received), 0, NULL, NULL) == 0);
            assert(ipv6 == INVALID_FD);
        }
    }
    for (int sending = 0; sending <= 1; ++sending) {
        for (int expired = 0; expired <= 1; ++expired) {
            grant_udp_destination(fixture, 0);
            uint64_t expiry = fixture->destinations[0].expires_at_ms;
            assert(sendto(fixture->targets[0], "", 0, 0,
                           (struct sockaddr *)&fixture->outbound_address,
                           address_length(&fixture->outbound_address)) == 0);
            assert(wait_for_io(fixture->outbound, POLLIN, monotonic_milliseconds() + 1000));
            deadline_io_socket = sending ? fixture->association : fixture->outbound;
            deadline_io_send_bytes = sending ? 1 : 0;
            deadline_io_recv_bytes = sending ? 0 : 1;
            deadline_io_triggers = 0;
            deadline_io_advance = expired ? IDLE_TIMEOUT_SECONDS + 1 : 0;
            int result = forward_udp_reply(fixture->outbound, fixture->association,
                                             &fixture->receiver_address, fixture->packet,
                                             fixture->destinations, monotonic_milliseconds() + 1000);
            deadline_io_socket = INVALID_FD;
            assert(deadline_io_triggers == 1 && (result != 0) == !expired);
            assert(fixture->destinations[0].expires_at_ms == expiry);
            atomic_store_explicit(&clock_advance_seconds, 0, memory_order_relaxed);
            int delivered = !expired || sending;
            assert(wait_for_io(fixture->receiver, POLLIN, monotonic_milliseconds() + 10) == delivered);
            if (delivered) {
                unsigned char reply[16];
                assert(recvfrom(fixture->receiver, (char *)reply, sizeof(reply), 0, NULL, NULL) == 10);
                assert(!memcmp(reply, "\0\0\0\1", 4));
                const struct sockaddr_in *target = (const struct sockaddr_in *)&fixture->addresses[0];
                assert(!memcmp(reply + 4, &target->sin_addr, 4));
                assert(!memcmp(reply + 8, &target->sin_port, 2));
            }
        }
    }
    wait_for_resolvers();
    fake_dns = previous_fake_dns;
    for (unsigned int i = 0; i < 4; ++i) close_socket(*sockets[i]);
    free(fixture);
#ifdef _WIN32
    WSACleanup();
#endif
    puts("UDP completion checks passed (numeric/DNS/cache sends, reply recv/send, empty datagrams, no late grants/cache).");
}

static void test_io_completion_deadlines(void) {
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    /* Keep this target port reserved but not listening: a permitted CONNECT
       must attempt it and return refusal, without waiting in the relay. */
    socket_t target = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    assert(target != INVALID_FD);
    struct sockaddr_in local = {0};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(TEST_LOOPBACK_IP);
    assert(bind(target, (struct sockaddr *)&local, sizeof(local)) == 0);
    socklen_t length = sizeof(local);
    assert(getsockname(target, (struct sockaddr *)&local, &length) == 0);
    unsigned short port = ntohs(local.sin_port);
    for (int command = 1; command <= 3; command += 2) {
        for (int expired = 0; expired <= 1; ++expired) {
            socket_t control[2];
            control_pair(control);
            const unsigned char request[] = {
                5, 1, 0, 5, (unsigned char)command, 0, 1, 127, 0, 0, 1,
                (unsigned char)(port >> 8), (unsigned char)port
            };
            assert(send(control[1], (const char *)request, sizeof(request), 0) == sizeof(request));
#ifdef _WIN32
            assert(shutdown(control[1], SD_SEND) == 0);
#else
            assert(shutdown(control[1], SHUT_WR) == 0);
#endif
            deadline_io_socket = control[0];
            deadline_io_recv_bytes = sizeof(request); /* Expire at the final port byte. */
            deadline_io_send_bytes = deadline_io_triggers = deadline_io_connects = 0;
            deadline_io_advance = expired ? HANDSHAKE_TIMEOUT_SECONDS + 1 : 0;
            handle_client(control[0]); /* Owns and closes the accepted socket. */
            deadline_io_socket = INVALID_FD;
            unsigned char reply[12];
            int count = 0, received;
            while ((received = recv(control[1], (char *)reply + count,
                                     sizeof(reply) - count, 0)) > 0) {
                count += received;
                if (count == sizeof(reply)) break;
            }
            printf("Handshake completion: command=%d expired=%d connects=%u reply_bytes=%d\n",
                   command, expired, deadline_io_connects, count);
            fflush(stdout);
            assert(deadline_io_triggers == 1);
            assert(count >= 2 && reply[0] == 5 && reply[1] == 0);
            assert(deadline_io_connects == (unsigned int)(!expired && command == 1));
            assert(count == (expired ? 2 : 12));
            if (!expired) assert(reply[2] == 5 && (command == 1 ? reply[3] != 0 : reply[3] == 0));
            close_socket(control[1]);
            atomic_store_explicit(&clock_advance_seconds, 0, memory_order_relaxed);
        }
    }
    close_socket(target);

    for (int sending = 0; sending <= 1; ++sending) {
        for (int expired = 0; expired <= 1; ++expired) {
            socket_t control[2];
            control_pair(control);
            const unsigned char payload[] = "completion bytes";
            unsigned char received[sizeof(payload)];
            if (!sending)
                assert(send(control[1], (const char *)payload, sizeof(payload), 0) == sizeof(payload));
            deadline_io_socket = control[0];
            deadline_io_recv_bytes = sending ? 0 : sizeof(payload);
            deadline_io_send_bytes = sending ? sizeof(payload) : 0;
            deadline_io_triggers = 0;
            deadline_io_advance = expired ? HANDSHAKE_TIMEOUT_SECONDS + 1 : 0;
            uint64_t deadline_ms = monotonic_milliseconds() + 1000;
            int result = sending ? send_all(control[0], payload, sizeof(payload), deadline_ms) :
                                   recv_all(control[0], received, sizeof(received), deadline_ms);
            deadline_io_socket = INVALID_FD;
            printf("I/O completion: sending=%d expired=%d result=%d\n", sending, expired, result);
            fflush(stdout);
            assert(deadline_io_triggers == 1 && result == !expired);
            if (sending)
                assert(recv_all(control[1], received, sizeof(received), monotonic_milliseconds() + 1000));
            assert(!memcmp(payload, received, sizeof(payload)));
            close_socket(control[0]);
            close_socket(control[1]);
            atomic_store_explicit(&clock_advance_seconds, 0, memory_order_relaxed);
        }
    }
#ifdef _WIN32
    WSACleanup();
#endif
    puts("I/O completion checks passed (original deadlines, final receive/send, no late TCP/UDP setup, valid requests, intact bytes).");
}

#ifdef _WIN32
static DWORD WINAPI associate_fixture_thread(LPVOID argument) {
#else
static void *associate_fixture_thread(void *argument) {
#endif
    socket_t client = *(socket_t *)argument;
    udp_associate(client, 0);
    close_socket(client);
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

#ifdef _WIN32
static DWORD WINAPI relay_fixture_thread(LPVOID argument) {
#else
static void *relay_fixture_thread(void *argument) {
#endif
    socket_t *peers = argument;
    relay(peers[0], peers[1]);
    close_socket(peers[0]);
    close_socket(peers[1]);
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

#if defined(_WIN32) || defined(__APPLE__)
static void assert_failed_udp_binding_closed(void) {
    assert(atomic_load_explicit(&udp_binding_failure, memory_order_relaxed) == 0);
    assert(failed_udp_binding_socket != INVALID_FD);
    int type;
    socklen_t length = sizeof(type);
    assert(getsockopt(failed_udp_binding_socket, SOL_SOCKET, SO_TYPE,
                       (char *)&type, &length) == -1);
#ifdef _WIN32
    assert(socket_error() == WSAENOTSOCK);
#else
    assert(socket_error() == EBADF);
#endif
    failed_udp_binding_socket = INVALID_FD;
}

static void test_udp_binding_failures(void) {
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    wait_for_resolvers();
    socket_t target = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    assert(target != INVALID_FD);
    struct sockaddr_in local = {0};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(TEST_LOOPBACK_IP);
    assert(bind(target, (struct sockaddr *)&local, sizeof(local)) == 0);
    socklen_t length = sizeof(local);
    assert(getsockname(target, (struct sockaddr *)&local, &length) == 0);
    unsigned short port = ntohs(local.sin_port);
    int previous_fake_dns = fake_dns;
    fake_dns = 1;
#ifdef _WIN32
    const int failures[] = {WSAENOBUFS, WSAEACCES};
#else
    /* Positive errors fail setting capacity; negative errors fail its query. */
    const int failures[] = {ENOBUFS, EACCES, -ENOBUFS, -EBADF};
#endif
    for (unsigned int i = 0; i < sizeof(failures) / sizeof(failures[0]); ++i) {
        struct udp_destination destinations[UDP_DESTINATION_LIMIT] = {0};
        struct udp_dns_entry cache[UDP_DNS_CACHE_LIMIT] = {0};
        socket_t ipv4 = INVALID_FD, ipv6 = INVALID_FD;
        unsigned int before = resolutions;
        atomic_store_explicit(&udp_binding_failure, failures[i], memory_order_relaxed);
        assert(!domain_request("binding.test", port, &ipv4, &ipv6, destinations, cache));
        assert(ipv4 == INVALID_FD && ipv6 == INVALID_FD && resolutions == before + 1);
        assert_failed_udp_binding_closed();
        for (unsigned int slot = 0; slot < UDP_DESTINATION_LIMIT; ++slot)
            assert(destinations[slot].expires_at_ms == 0);
        for (unsigned int slot = 0; slot < UDP_DNS_CACHE_LIMIT; ++slot)
            assert(cache[slot].expires_at_ms == 0);
        assert(!wait_for_io(target, POLLIN, monotonic_milliseconds() + 10));
        assert(domain_request("binding.test", port, &ipv4, &ipv6, destinations, cache));
        assert(resolutions == before + 2);
        assert(wait_for_io(target, POLLIN, monotonic_milliseconds() + 1000));
        char received;
        assert(recvfrom(target, &received, sizeof(received), 0, NULL, NULL) == 0);
        close_socket(ipv4);

        socket_t control[2];
        control_pair(control);
        assert(set_nonblocking(control[1], 1));
        atomic_store_explicit(&udp_binding_failure, failures[i], memory_order_relaxed);
        udp_associate(control[0], 0);
        unsigned char reply[10];
        assert(recv_all(control[1], reply, sizeof(reply), monotonic_milliseconds() + 1000));
        assert(reply[0] == 5 && reply[1] == 1 && reply[2] == 0 && reply[3] == 1);
        assert_failed_udp_binding_closed();
        close_socket(control[0]);
        close_socket(control[1]);

        control_pair(control);
        assert(set_nonblocking(control[1], 1));
#ifdef _WIN32
        HANDLE thread = CreateThread(NULL, 0, associate_fixture_thread, &control[0], 0, NULL);
        assert(thread != NULL);
#else
        pthread_t thread;
        assert(pthread_create(&thread, NULL, associate_fixture_thread, &control[0]) == 0);
#endif
        assert(recv_all(control[1], reply, sizeof(reply), monotonic_milliseconds() + 1000));
        assert(reply[0] == 5 && reply[1] == 0 && reply[2] == 0 && reply[3] == 1);
#ifdef _WIN32
        assert(shutdown(control[1], SD_SEND) == 0);
        assert(WaitForSingleObject(thread, 400) == WAIT_OBJECT_0);
        CloseHandle(thread);
#else
        assert(shutdown(control[1], SHUT_WR) == 0);
        assert(pthread_join(thread, NULL) == 0);
#endif
        close_socket(control[1]);
    }
    wait_for_resolvers();
    fake_dns = previous_fake_dns;
    close_socket(target);
#ifdef _WIN32
    WSACleanup();
    puts("Windows UDP binding checks passed (provider failures, closed sockets, no stale grants/cache, retry, association recovery).");
#else
    socket_t configured = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    assert(configured != INVALID_FD);
    int capacity = UDP_BUFFER_SIZE * 2;
    assert(setsockopt(configured, SOL_SOCKET, SO_SNDBUF, &capacity, sizeof(capacity)) == 0);
    length = sizeof(capacity);
    assert(getsockopt(configured, SOL_SOCKET, SO_SNDBUF, &capacity, &length) == 0);
    int previous_capacity = capacity;
    assert(set_udp_socket_options(configured));
    assert(getsockopt(configured, SOL_SOCKET, SO_SNDBUF, &capacity, &length) == 0);
    assert(capacity >= previous_capacity);
    close_socket(configured);
    puts("macOS UDP buffer checks passed (query/setup failures, closed sockets, no stale grants/cache, retry, association recovery, larger capacity preserved).");
#endif
}
#endif

static void test_expired_ready_events(void) {
    observe_real_clock = 1;
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    for (int upstream = 0; upstream <= 1; ++upstream) {
        socket_t client[2], target[2];
        control_pair(client);
        control_pair(target);
        socket_t peers[2] = {client[0], target[0]};
        atomic_store_explicit(&expired_poll_control, client[0], memory_order_release);
#ifdef _WIN32
        HANDLE thread = CreateThread(NULL, 0, relay_fixture_thread, peers, 0, NULL);
        assert(thread != NULL);
#else
        pthread_t thread;
        assert(pthread_create(&thread, NULL, relay_fixture_thread, peers) == 0);
#endif
        socket_t source = upstream ? client[1] : target[1];
        socket_t receiver = upstream ? target[1] : client[1];
        uint64_t observation_deadline_ms = monotonic_milliseconds() + 400;
        assert(send(source, "late", 4, 0) == 4);
        /* Force the worker's clock jump to happen after this observer's budget
           starts. It must still close promptly without forwarding late data. */
        while (atomic_load_explicit(&clock_advance_seconds, memory_order_relaxed) !=
               IDLE_TIMEOUT_SECONDS + 1) {
            assert(remaining_milliseconds(observation_deadline_ms));
            retry_pause(1);
        }
        assert(wait_for_io(receiver, POLLIN, observation_deadline_ms));
        char received[8];
        assert(recv(receiver, received, sizeof(received), 0) == 0);
#ifdef _WIN32
        assert(WaitForSingleObject(thread, 400) == WAIT_OBJECT_0);
        CloseHandle(thread);
#else
        assert(pthread_join(thread, NULL) == 0);
#endif
        assert(atomic_load_explicit(&clock_advance_seconds, memory_order_relaxed) ==
               IDLE_TIMEOUT_SECONDS + 1);
        close_socket(client[1]);
        close_socket(target[1]);
        atomic_store_explicit(&clock_advance_seconds, 0, memory_order_relaxed);
    }

    socket_t control[2];
    control_pair(control);
    assert(set_nonblocking(control[1], 1));
    socket_t target = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    socket_t sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    assert(target != INVALID_FD && sender != INVALID_FD);
    struct sockaddr_in local = {0};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(TEST_LOOPBACK_IP);
    assert(bind(target, (struct sockaddr *)&local, sizeof(local)) == 0);
    socklen_t length = sizeof(local);
    assert(getsockname(target, (struct sockaddr *)&local, &length) == 0);
    unsigned short port = ntohs(local.sin_port);
#ifdef _WIN32
    HANDLE thread = CreateThread(NULL, 0, associate_fixture_thread, &control[0], 0, NULL);
    assert(thread != NULL);
#else
    pthread_t thread;
    assert(pthread_create(&thread, NULL, associate_fixture_thread, &control[0]) == 0);
#endif
    unsigned char reply[10];
    assert(recv_all(control[1], reply, sizeof(reply), monotonic_milliseconds() + 1000));
    assert(reply[0] == 5 && reply[1] == 0 && reply[3] == 1);
    struct sockaddr_in relay_address = {0};
    relay_address.sin_family = AF_INET;
    memcpy(&relay_address.sin_addr, reply + 4, 4);
    memcpy(&relay_address.sin_port, reply + 8, 2);
    const unsigned char packet[] = {0, 0, 0, 1, 127, 0, 0, 1,
                                    (unsigned char)(port >> 8), (unsigned char)port,
                                    'u', 'd', 'p'};
    assert(sendto(sender, (const char *)packet, sizeof(packet), 0,
                   (struct sockaddr *)&relay_address, sizeof(relay_address)) == sizeof(packet));
    assert(wait_for_io(target, POLLIN, monotonic_milliseconds() + 1000));
    struct sockaddr_in outbound;
    length = sizeof(outbound);
    char received[8];
    assert(recvfrom(target, received, sizeof(received), 0,
                     (struct sockaddr *)&outbound, &length) == 3);
    assert(memcmp(received, packet + 10, 3) == 0);
    atomic_store_explicit(&expired_poll_control, control[0], memory_order_release);
    assert(sendto(target, "late", 4, 0, (struct sockaddr *)&outbound, length) == 4);
    assert(!wait_for_io(sender, POLLIN, monotonic_milliseconds() + 100));
    assert(wait_for_io(control[1], POLLIN, monotonic_milliseconds() + 400));
    assert(recv(control[1], received, sizeof(received), 0) == 0);
#ifdef _WIN32
    assert(WaitForSingleObject(thread, 400) == WAIT_OBJECT_0);
    CloseHandle(thread);
#else
    assert(pthread_join(thread, NULL) == 0);
#endif
    assert(atomic_load_explicit(&clock_advance_seconds, memory_order_relaxed) ==
           IDLE_TIMEOUT_SECONDS + 1);
    atomic_store_explicit(&clock_advance_seconds, 0, memory_order_relaxed);
    close_socket(control[1]);
    close_socket(sender);
    close_socket(target);
#ifdef _WIN32
    WSACleanup();
#endif
    observe_real_clock = 0;
    puts("Expired readiness checks passed (TCP both directions, UDP replies, no idle revival, real-time observer).");
}

static void test_relay_first_send(void) {
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    for (int upstream = 0; upstream <= 1; ++upstream) {
        for (int blocked = 0; blocked <= 1; ++blocked) {
            socket_t source[2], destination[2];
            control_pair(source);
            control_pair(destination);
            const unsigned char payload[] = "data before FIN";
            assert(send(source[1], (const char *)payload, sizeof(payload), 0) == sizeof(payload));
#ifdef _WIN32
            int how = SD_SEND;
#else
            int how = SHUT_WR;
#endif
            assert(shutdown(source[1], how) == 0);
            assert(shutdown(destination[1], how) == 0);
            relay_sends = relay_write_polls = 0;
            relay_block_first = blocked;
            relay_output = destination[0];
            if (upstream) relay(source[0], destination[0]);
            else relay(destination[0], source[0]);
            relay_output = INVALID_FD;
            assert(relay_sends >= (unsigned int)(1 + blocked));
            assert(set_nonblocking(destination[1], 1));
            unsigned char received[sizeof(payload)];
            uint64_t deadline_ms = monotonic_milliseconds() + 1000;
            assert(recv_all(destination[1], received, sizeof(received), deadline_ms));
            assert(!memcmp(received, payload, sizeof(payload)));
            assert(wait_for_io(destination[1], POLLIN, deadline_ms));
            assert(recv(destination[1], (char *)received, sizeof(received), 0) == 0);
            for (int i = 0; i < 2; ++i) {
                close_socket(source[i]);
                close_socket(destination[i]);
            }
        }
    }
#ifdef _WIN32
    WSACleanup();
#endif
    puts("TCP first-send checks passed (both directions, no initial write poll, blocked retry, payload before FIN).");
}

static void test_relay_completion_deadlines(void) {
    observe_real_clock = 1;
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    for (int upstream = 0; upstream <= 1; ++upstream) {
        for (int sending = 0; sending <= 1; ++sending) {
            for (int expired = 0; expired <= 1; ++expired) {
                socket_t client[2], target[2];
                control_pair(client);
                control_pair(target);
                socket_t peers[2] = {client[0], target[0]};
                socket_t source = upstream ? client[1] : target[1];
                socket_t receiver = upstream ? target[1] : client[1];
                const unsigned char payload[] = "idle completion";
                deadline_io_socket = sending ? (upstream ? target[0] : client[0]) :
                                               (upstream ? client[0] : target[0]);
                deadline_io_recv_bytes = sending ? 0 : sizeof(payload);
                deadline_io_send_bytes = sending ? sizeof(payload) : 0;
                deadline_io_triggers = 0;
                deadline_io_advance = expired ? IDLE_TIMEOUT_SECONDS + 1 : 0;
                assert(send(source, (const char *)payload, sizeof(payload), 0) == sizeof(payload));
#ifdef _WIN32
                HANDLE thread = CreateThread(NULL, 0, relay_fixture_thread, peers, 0, NULL);
                assert(thread != NULL);
#else
                pthread_t thread;
                assert(pthread_create(&thread, NULL, relay_fixture_thread, peers) == 0);
#endif
                unsigned char received[sizeof(payload)];
                uint64_t deadline_ms = monotonic_milliseconds() + 400;
                if (!expired || sending) {
                    assert(recv_all(receiver, received, sizeof(received), deadline_ms));
                    assert(!memcmp(received, payload, sizeof(payload)));
                }
                if (expired) {
                    /* Keep both peers open: only expiry may end this relay. */
                    assert(wait_for_io(receiver, POLLIN, deadline_ms));
                    assert(recv(receiver, (char *)received, sizeof(received), 0) == 0);
                } else {
                    assert(shutdown(source,
#ifdef _WIN32
                                    SD_SEND
#else
                                    SHUT_WR
#endif
                                   ) == 0);
                    assert(shutdown(receiver,
#ifdef _WIN32
                                    SD_SEND
#else
                                    SHUT_WR
#endif
                                   ) == 0);
                }
#ifdef _WIN32
                assert(WaitForSingleObject(thread, 400) == WAIT_OBJECT_0);
                CloseHandle(thread);
#else
                assert(pthread_join(thread, NULL) == 0);
#endif
                assert(deadline_io_triggers == 1);
                deadline_io_socket = INVALID_FD;
                atomic_store_explicit(&clock_advance_seconds, 0, memory_order_relaxed);
                close_socket(client[1]);
                close_socket(target[1]);
            }
        }
    }
#ifdef _WIN32
    WSACleanup();
#endif
    observe_real_clock = 0;
    puts("TCP completion checks passed (both directions, late recv/send, no idle revival, valid payloads and FIN).");
}

static void test_udp_control_backlog(void) {
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    for (int closed = 0; closed <= 1; ++closed) {
        socket_t control[2];
        control_pair(control);
        int receive_size = 512 * 1024;
        assert(setsockopt(control[0], SOL_SOCKET, SO_RCVBUF,
                         (const char *)&receive_size, sizeof(receive_size)) == 0);
        assert(set_nonblocking(control[1], 1));
        const size_t backlog_size = 200 * 1024;
        unsigned char *backlog = malloc(backlog_size);
        assert(backlog != NULL);
        memset(backlog, 'b', backlog_size);
        uint64_t deadline_ms = monotonic_milliseconds() + 2000;
        assert(send_all(control[1], backlog, backlog_size, deadline_ms));
        free(backlog);
        if (closed) {
#ifdef _WIN32
            assert(shutdown(control[1], SD_SEND) == 0);
#else
            assert(shutdown(control[1], SHUT_WR) == 0);
#endif
        }
        /* The entire backlog must be in the receiver, not the sender's queue. */
        for (;;) {
#ifdef _WIN32
            u_long queued;
            assert(ioctlsocket(control[0], FIONREAD, &queued) == 0);
#else
            int queued;
            assert(ioctl(control[0], FIONREAD, &queued) == 0);
#endif
            if ((size_t)queued == backlog_size) break;
            assert(remaining_milliseconds(deadline_ms));
            retry_pause(1);
        }
        socket_t target = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        socket_t sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        assert(target != INVALID_FD && sender != INVALID_FD);
        struct sockaddr_in local = {0};
        local.sin_family = AF_INET;
        local.sin_addr.s_addr = htonl(TEST_LOOPBACK_IP);
        assert(bind(target, (struct sockaddr *)&local, sizeof(local)) == 0);
        socklen_t length = sizeof(local);
        assert(getsockname(target, (struct sockaddr *)&local, &length) == 0);
        unsigned short port = ntohs(local.sin_port);
        udp_fixture_control = control[0];
        atomic_store_explicit(&udp_fixture_phase, 0, memory_order_relaxed);
#ifdef _WIN32
        HANDLE thread = CreateThread(NULL, 0, associate_fixture_thread, &control[0], 0, NULL);
        assert(thread != NULL);
#else
        pthread_t thread;
        assert(pthread_create(&thread, NULL, associate_fixture_thread, &control[0]) == 0);
#endif
        unsigned char reply[10];
        assert(recv_all(control[1], reply, sizeof(reply), deadline_ms));
        assert(reply[0] == 5 && reply[1] == 0 && reply[3] == 1);
        struct sockaddr_in relay_address = {0};
        relay_address.sin_family = AF_INET;
        memcpy(&relay_address.sin_addr, reply + 4, 4);
        memcpy(&relay_address.sin_port, reply + 8, 2);
        const unsigned char packet[] = {0, 0, 0, 1, 127, 0, 0, 1,
                                        (unsigned char)(port >> 8), (unsigned char)port,
                                        'u', 'd', 'p'};
        assert(sendto(sender, (const char *)packet, sizeof(packet), 0,
                       (struct sockaddr *)&relay_address, sizeof(relay_address)) == sizeof(packet));
        atomic_store_explicit(&udp_fixture_phase, 1, memory_order_release);
        if (!closed) {
            assert(wait_for_io(target, POLLIN, deadline_ms));
            unsigned char received[4];
            assert(recvfrom(target, (char *)received, sizeof(received), 0, NULL, NULL) == 3);
            assert(memcmp(received, packet + 10, 3) == 0);
#ifdef _WIN32
            assert(shutdown(control[1], SD_SEND) == 0);
#else
            assert(shutdown(control[1], SHUT_WR) == 0);
#endif
        }
        assert(wait_for_io(control[1], POLLIN, monotonic_milliseconds() + 400));
        char eof;
        assert(recv(control[1], &eof, 1, 0) == 0);
#ifdef _WIN32
        assert(WaitForSingleObject(thread, 400) == WAIT_OBJECT_0);
        CloseHandle(thread);
#else
        assert(pthread_join(thread, NULL) == 0);
#endif
        if (closed)
            assert(!wait_for_io(target, POLLIN, monotonic_milliseconds() + 100));
        udp_fixture_control = INVALID_FD;
        close_socket(control[1]);
        close_socket(target);
        close_socket(sender);
    }
#ifdef _WIN32
    WSACleanup();
#endif
    puts("UDP backlog checks passed (200 KiB queued, intact live request, EOF before numeric forwarding).");
}

static void test_udp_control_fairness(void) {
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    socket_t control[2];
    control_pair(control);
    struct resolver_job ready = {0};
#ifdef _WIN32
    ready.ready = CreateEventA(NULL, TRUE, TRUE, NULL);
    assert(ready.ready != NULL);
#else
    assert(pipe(ready.ready) >= 0);
    assert(write(ready.ready[1], "r", 1) == 1);
#endif
    continuous_control = control[0];
    continuous_reads = 0;
    /* Ready DNS must be observed before the budget expires, despite new bytes. */
    uint64_t start = monotonic_milliseconds();
    assert(wait_for_resolver(&ready, control[0], RESOLVE_UDP, start + 400));
    assert(continuous_reads && monotonic_milliseconds() - start < 250);
    control_query_failure = 1;
    assert(!wait_for_resolver(&ready, control[0], RESOLVE_UDP,
                              monotonic_milliseconds() + 400));
    control_query_failure = 2;
    assert(wait_for_resolver(&ready, control[0], RESOLVE_UDP,
                             monotonic_milliseconds() + 400));
    assert(control_query_failure == 0);
    assert(!udp_control_open(control[0], monotonic_milliseconds()));

    socket_t target = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    assert(target != INVALID_FD);
    struct sockaddr_in local = {0};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(TEST_LOOPBACK_IP);
    assert(bind(target, (struct sockaddr *)&local, sizeof(local)) == 0);
    socklen_t length = sizeof(local);
    assert(getsockname(target, (struct sockaddr *)&local, &length) == 0);
    unsigned short port = ntohs(local.sin_port);
    const char host[] = "fair.test";
    const char payload[] = "pending UDP payload stays intact";
    unsigned char packet[7 + sizeof(host) - 1 + sizeof(payload)] = {0, 0, 0, 3};
    packet[4] = sizeof(host) - 1;
    memcpy(packet + 5, host, sizeof(host) - 1);
    packet[5 + sizeof(host) - 1] = (unsigned char)(port >> 8);
    packet[6 + sizeof(host) - 1] = (unsigned char)port;
    memcpy(packet + 7 + sizeof(host) - 1, payload, sizeof(payload));
    socket_t ipv4 = INVALID_FD, ipv6 = INVALID_FD;
    struct udp_destination destinations[UDP_DESTINATION_LIMIT] = {0};
    struct udp_dns_entry cache[UDP_DNS_CACHE_LIMIT] = {0};
    fake_dns = 1;
    assert(forward_udp_request(packet, sizeof(packet), &ipv4, &ipv6, destinations,
                                cache, monotonic_milliseconds() + 2000, control[0]) == 1);
    assert(wait_for_io(target, POLLIN, monotonic_milliseconds() + 1000));
    char received[sizeof(payload) + 1];
    assert(recvfrom(target, received, sizeof(received), 0, NULL, NULL) == sizeof(payload));
    assert(memcmp(received, payload, sizeof(payload)) == 0);
    assert(cached_entry(cache, host)->address.ss_family == AF_INET);
    wait_for_resolvers();
    fake_dns = 0;
    continuous_control = INVALID_FD;
    if (ipv4 != INVALID_FD) close_socket(ipv4);
    if (ipv6 != INVALID_FD) close_socket(ipv6);
    close_socket(target);
    close_socket(control[0]);
    close_socket(control[1]);
#ifdef _WIN32
    CloseHandle(ready.ready);
    WSACleanup();
#else
    close(ready.ready[0]);
    close(ready.ready[1]);
#endif
    puts("UDP control fairness checks passed (continuous input, ready DNS, query errors, intact payload).");
}

struct control_closer {
    socket_t peer;
    unsigned int dns_calls;
    int abortive, wait_connect;
};

#ifdef _WIN32
static DWORD WINAPI close_control_thread(LPVOID argument) {
#else
static void *close_control_thread(void *argument) {
#endif
    struct control_closer *closer = argument;
    uint64_t deadline_ms = monotonic_milliseconds() + 1000;
    while (atomic_load_explicit(&held_dns_calls, memory_order_acquire) < closer->dns_calls) {
        assert(remaining_milliseconds(deadline_ms));
        retry_pause(1);
    }
    while (closer->wait_connect && !atomic_load_explicit(&connect_started, memory_order_acquire)) {
        assert(remaining_milliseconds(deadline_ms));
        retry_pause(1);
    }
    retry_pause(50);
    unsigned char ignored[4096] = {0};
    assert(send_all(closer->peer, ignored, sizeof(ignored), deadline_ms));
    if (closer->abortive) {
        struct linger reset = {1, 0};
        assert(setsockopt(closer->peer, SOL_SOCKET, SO_LINGER,
                         (const char *)&reset, sizeof(reset)) == 0);
        close_socket(closer->peer);
        closer->peer = INVALID_FD;
    } else {
#ifdef _WIN32
        assert(shutdown(closer->peer, SD_SEND) == 0);
#else
        assert(shutdown(closer->peer, SHUT_WR) == 0);
#endif
    }
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

static void test_resolver_control_close(void) {
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    struct addrinfo hints = {0}, *addresses = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = AI_NUMERICSERV;
    socket_t control[2];
    reset_held_dns();
    control_pair(control);
    close_socket(control[1]);
    assert(wait_for_io(control[0], POLLIN, monotonic_milliseconds() + 1000));
    assert(resolve_target("held.test", "80", &hints, &addresses,
                          monotonic_milliseconds() + 1000, control[0], RESOLVE_UDP) == EAI_AGAIN);
    assert(addresses == NULL && atomic_load_explicit(&active_resolvers, memory_order_acquire) == 0);
    assert(atomic_load_explicit(&held_dns_calls, memory_order_relaxed) == 0);
    close_socket(control[0]);

    for (int queued = 0; queued <= 1; ++queued) {
        reset_held_dns();
        if (queued)
            for (unsigned int i = 0; i < MAX_RESOLVERS; ++i)
                assert(resolve_target("held.test", "80", &hints, &addresses,
                                      monotonic_milliseconds() + 20, INVALID_FD, RESOLVE_TCP) == EAI_AGAIN);
        unsigned int expected_jobs = queued ? MAX_RESOLVERS : 1;
        control_pair(control);
        struct control_closer closer = {.peer = control[1], .dns_calls = expected_jobs};
#ifdef _WIN32
        HANDLE thread = CreateThread(NULL, 0, close_control_thread, &closer, 0, NULL);
        assert(thread != NULL);
#else
        pthread_t thread;
        assert(pthread_create(&thread, NULL, close_control_thread, &closer) == 0);
#endif
        uint64_t start = monotonic_milliseconds();
        assert(resolve_target(queued ? "127.0.0.1" : "held.test", "80", &hints, &addresses,
                              start + 1000, control[0], RESOLVE_UDP) == EAI_AGAIN);
        assert(addresses == NULL && monotonic_milliseconds() - start < 500);
#ifdef _WIN32
        assert(WaitForSingleObject(thread, 1000) == WAIT_OBJECT_0);
        CloseHandle(thread);
#else
        assert(pthread_join(thread, NULL) == 0);
#endif
        /* Cancelling a caller does not free the still-running resolver's slot. */
        assert(atomic_load_explicit(&active_resolvers, memory_order_acquire) == expected_jobs);
        assert(atomic_load_explicit(&held_dns_calls, memory_order_relaxed) == expected_jobs);
        assert(atomic_load_explicit(&held_dns_freed, memory_order_relaxed) == 0);
        atomic_store_explicit(&release_held_dns, 1, memory_order_release);
        wait_for_resolvers();
        assert(atomic_load_explicit(&held_dns_freed, memory_order_relaxed) == expected_jobs);
        close_socket(control[0]);
        close_socket(control[1]);
    }
#ifdef _WIN32
    for (int failure = 4; failure <= 5; ++failure) {
        reset_held_dns();
        control_pair(control);
        resolver_setup_failure = failure;
        assert(resolve_target("held.test", "80", &hints, &addresses,
                              monotonic_milliseconds() + 1000, control[0], RESOLVE_UDP) == EAI_AGAIN);
        assert(addresses == NULL);
        if (failure == 5) {
            assert(failed_control_event != WSA_INVALID_EVENT);
            assert(WaitForSingleObject(failed_control_event, 0) == WAIT_FAILED);
        }
        resolver_setup_failure = 0;
        atomic_store_explicit(&release_held_dns, 1, memory_order_release);
        wait_for_resolvers();
        /* Event setup can fail before the worker enters the resolver. Only
           workers that actually started need to free a late DNS result. */
        unsigned int calls = atomic_load_explicit(&held_dns_calls, memory_order_relaxed);
        assert(calls <= 1);
        assert(atomic_load_explicit(&held_dns_freed, memory_order_relaxed) == calls);
        assert(resolve_target("127.0.0.1", "80", &hints, &addresses,
                              monotonic_milliseconds() + 1000, control[0], RESOLVE_UDP) == 0);
        freeaddrinfo(addresses);
        wait_for_resolvers();
        close_socket(control[0]);
        close_socket(control[1]);
    }
    WSACleanup();
#endif
    puts("UDP control checks passed (closed, resolving, queued, late cleanup, recovery).");
}

static void test_resolver_tcp_reset(void) {
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    struct addrinfo hints = {0}, *addresses = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICSERV;
    socket_t control[2];
    reset_held_dns();
    control_pair(control);
    struct linger reset = {1, 0};
    assert(setsockopt(control[1], SOL_SOCKET, SO_LINGER,
                     (const char *)&reset, sizeof(reset)) == 0);
    close_socket(control[1]);
    assert(wait_for_io(control[0], POLLIN, monotonic_milliseconds() + 1000));
    assert(resolve_target("held.test", "80", &hints, &addresses,
                          monotonic_milliseconds() + 1000, control[0], RESOLVE_TCP) == EAI_AGAIN);
    assert(addresses == NULL && atomic_load_explicit(&active_resolvers, memory_order_acquire) == 0);
    assert(atomic_load_explicit(&held_dns_calls, memory_order_relaxed) == 0);
    close_socket(control[0]);

    for (int queued = 0; queued <= 1; ++queued) {
        reset_held_dns();
        if (queued)
            for (unsigned int i = 0; i < MAX_RESOLVERS; ++i)
                assert(resolve_target("held.test", "80", &hints, &addresses,
                                      monotonic_milliseconds() + 20, INVALID_FD, RESOLVE_TCP) == EAI_AGAIN);
        unsigned int expected_jobs = queued ? MAX_RESOLVERS : 1;
        control_pair(control);
        struct control_closer closer = {.peer = control[1], .dns_calls = expected_jobs, .abortive = 1};
#ifdef _WIN32
        HANDLE thread = CreateThread(NULL, 0, close_control_thread, &closer, 0, NULL);
        assert(thread != NULL);
#else
        pthread_t thread;
        assert(pthread_create(&thread, NULL, close_control_thread, &closer) == 0);
#endif
        uint64_t start = monotonic_milliseconds();
        assert(resolve_target(queued ? "127.0.0.1" : "held.test", "80", &hints, &addresses,
                              start + 1000, control[0], RESOLVE_TCP) == EAI_AGAIN);
        assert(addresses == NULL && monotonic_milliseconds() - start < 500);
#ifdef _WIN32
        assert(WaitForSingleObject(thread, 1000) == WAIT_OBJECT_0);
        CloseHandle(thread);
#else
        assert(pthread_join(thread, NULL) == 0);
#endif
        assert(closer.peer == INVALID_FD);
        assert(atomic_load_explicit(&active_resolvers, memory_order_acquire) == expected_jobs);
        assert(atomic_load_explicit(&held_dns_calls, memory_order_relaxed) == expected_jobs);
        assert(atomic_load_explicit(&held_dns_freed, memory_order_relaxed) == 0);
        atomic_store_explicit(&release_held_dns, 1, memory_order_release);
        wait_for_resolvers();
        assert(atomic_load_explicit(&held_dns_freed, memory_order_relaxed) == expected_jobs);
        close_socket(control[0]);
    }
#ifdef _WIN32
    WSACleanup();
#endif
    puts("TCP DNS reset checks passed (before queuing, resolving, queued, retained worker slots, late cleanup).");
}

#ifdef _WIN32
static DWORD WINAPI release_dns_thread(LPVOID argument) {
#else
static void *release_dns_thread(void *argument) {
#endif
    (void)argument;
    retry_pause(50);
    atomic_store_explicit(&release_held_dns, 1, memory_order_release);
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

static void test_resolver_setup_cancellation(void) {
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    struct addrinfo hints = {0};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICSERV;
    for (int mode = RESOLVE_TCP; mode <= RESOLVE_UDP; ++mode) {
        for (int action = 1; action <= 4; ++action) {
            if ((mode == RESOLVE_TCP && action == 2) ||
                (mode == RESOLVE_UDP && action >= 3)) continue;
            reset_held_dns();
            socket_t control[2];
            control_pair(control);
            resolver_setup_control = control[0];
            resolver_setup_peer = control[1];
            resolver_setup_starts = 0;
            resolver_setup_action = action;
            struct addrinfo *addresses = NULL;
            int allowed = action == 4; /* TCP data and FIN remain valid. */
            int error = resolve_target(allowed ? "127.0.0.1" : "held.test", "80", &hints,
                                        &addresses, monotonic_milliseconds() + 1000,
                                        control[0], (enum resolver_control_mode)mode);
            unsigned int starts = resolver_setup_starts;
            unsigned int retained = atomic_load_explicit(&active_resolvers, memory_order_acquire);
            resolver_setup_action = 0;
            atomic_store_explicit(&clock_advance_seconds, 0, memory_order_relaxed);
            atomic_store_explicit(&release_held_dns, 1, memory_order_release);
            wait_for_resolvers();
            if (allowed) {
                assert(error == 0 && addresses != NULL && starts == 1);
                freeaddrinfo(addresses);
                char payload[sizeof(resolver_setup_payload)];
                assert(recv_all(control[0], (unsigned char *)payload,
                                 sizeof(resolver_setup_payload) - 1,
                                 monotonic_milliseconds() + 1000));
                assert(!memcmp(payload, resolver_setup_payload, sizeof(resolver_setup_payload) - 1));
                assert(wait_for_io(control[0], POLLIN, monotonic_milliseconds() + 1000));
                assert(recv(control[0], payload, sizeof(payload), 0) == 0);
            } else {
                printf("Resolver setup cancellation: mode=%d action=%d starts=%u retained=%u\n",
                       mode, action, starts, retained);
                fflush(stdout);
                assert(error == EAI_AGAIN && addresses == NULL);
                assert(starts == 0 && retained == 0);
                assert(atomic_load_explicit(&held_dns_calls, memory_order_relaxed) == 0);
            }
            assert(resolver_setup_job == NULL);
#ifdef _WIN32
            assert(WaitForSingleObject(failed_resolver_event, 0) == WAIT_FAILED);
            assert(GetLastError() == ERROR_INVALID_HANDLE);
#else
            for (int i = 0; i < 2; ++i) {
                assert(fcntl(failed_resolver_pipe[i], F_GETFD) == -1);
                assert(errno == EBADF);
            }
#endif
            close_socket(control[0]);
            if (resolver_setup_peer != INVALID_FD) close_socket(resolver_setup_peer);
            resolver_setup_control = resolver_setup_peer = INVALID_FD;
            assert(resolve_target("127.0.0.1", "80", &hints, &addresses,
                                  monotonic_milliseconds() + 1000, INVALID_FD, RESOLVE_TCP) == 0);
            freeaddrinfo(addresses);
            wait_for_resolvers();
        }
    }
#ifdef _WIN32
    WSACleanup();
#endif
    reset_held_dns();
    puts("Resolver setup checks passed (expired budgets, UDP FIN, TCP reset, no worker starts, cleanup, TCP payload/FIN, recovery).");
}

#ifndef _WIN32
static void test_resolver_positive_pipe(void) {
    struct addrinfo hints = {0};
    hints.ai_family = AF_INET;
    hints.ai_flags = AI_NUMERICSERV;
    for (int mode = RESOLVE_TCP; mode <= RESOLVE_UDP; ++mode) {
        reset_held_dns();
        hints.ai_socktype = mode == RESOLVE_TCP ? SOCK_STREAM : SOCK_DGRAM;
        resolver_pipe_positive = 1;
        struct addrinfo *addresses = NULL;
        int error = resolve_target("localhost", "80", &hints, &addresses,
                                    monotonic_milliseconds() + 1000, INVALID_FD,
                                    (enum resolver_control_mode)mode);
        printf("Resolver positive pipe: mode=%d result=%d descriptors=%d,%d\n",
               mode, error, failed_resolver_pipe[0], failed_resolver_pipe[1]);
        fflush(stdout);
        assert(error == 0 && addresses != NULL);
        freeaddrinfo(addresses);
        wait_for_resolvers();
        resolver_pipe_positive = 0;
        assert(resolver_setup_job == NULL);
        for (int i = 0; i < 2; ++i) {
            assert(fcntl(failed_resolver_pipe[i], F_GETFD) == -1);
            assert(errno == EBADF);
        }
        assert(resolve_target("localhost", "80", &hints, &addresses,
                              monotonic_milliseconds() + 1000, INVALID_FD,
                              (enum resolver_control_mode)mode) == 0);
        freeaddrinfo(addresses);
        wait_for_resolvers();
    }
    reset_held_dns();
    puts("Resolver positive pipe checks passed (TCP/UDP DNS, valid descriptors, closed pipes/job, recovery).");
}
#endif

static void test_resolver_delayed_entry(void) {
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    struct addrinfo hints = {0};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICSERV;
    for (int mode = RESOLVE_TCP; mode <= RESOLVE_UDP; ++mode) {
        for (int expired = 0; expired <= 1; ++expired) {
            reset_held_dns();
            socket_t control[2];
            control_pair(control);
            resolver_entry_delay = 1;
            resolver_entry_advance_seconds = expired ? 2 : 1;
            atomic_store_explicit(&resolver_entry_started, 0, memory_order_relaxed);
            atomic_store_explicit(&resolver_entry_calls, 0, memory_order_relaxed);
            struct addrinfo *addresses = NULL;
            int error = resolve_target(expired ? "held.test" : "127.0.0.1", "80", &hints,
                                        &addresses, monotonic_milliseconds() + (expired ? 1000 : 5000),
                                        control[0], (enum resolver_control_mode)mode);
            /* Observe entry before using the shifted clock for a cleanup wait. */
            unsigned int waits = 0;
            while (!atomic_load_explicit(&resolver_entry_started, memory_order_acquire)) {
                assert(waits++ < 1000);
                retry_pause(1);
            }
            atomic_store_explicit(&release_held_dns, 1, memory_order_release);
            wait_for_resolvers();
            unsigned int calls = atomic_load_explicit(&resolver_entry_calls, memory_order_relaxed);
            resolver_entry_delay = 0;
            atomic_store_explicit(&clock_advance_seconds, 0, memory_order_relaxed);
            printf("Resolver delayed entry: mode=%d expired=%d calls=%u slots=%u\n",
                   mode, expired, calls,
                   atomic_load_explicit(&active_resolvers, memory_order_acquire));
            fflush(stdout);
            if (expired) {
                assert(error == EAI_AGAIN && addresses == NULL && calls == 0);
                assert(atomic_load_explicit(&held_dns_calls, memory_order_relaxed) == 0);
            } else {
                assert(error == 0 && addresses != NULL && calls == 1);
                freeaddrinfo(addresses);
            }
            assert(resolver_setup_job == NULL);
#ifdef _WIN32
            assert(WaitForSingleObject(failed_resolver_event, 0) == WAIT_FAILED);
            assert(GetLastError() == ERROR_INVALID_HANDLE);
#else
            for (int i = 0; i < 2; ++i) {
                assert(fcntl(failed_resolver_pipe[i], F_GETFD) == -1);
                assert(errno == EBADF);
            }
#endif
            close_socket(control[0]);
            close_socket(control[1]);
            assert(resolve_target("127.0.0.1", "80", &hints, &addresses,
                                  monotonic_milliseconds() + 1000, INVALID_FD, RESOLVE_TCP) == 0);
            freeaddrinfo(addresses);
            wait_for_resolvers();
        }
    }
    reset_held_dns();
#ifdef _WIN32
    WSACleanup();
#endif
    puts("Resolver entry checks passed (original budget, expired worker skips resolver, valid worker resolves, cleanup, recovery).");
}

static void test_resolver_abandoned_entry(void) {
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    const struct { enum resolver_control_mode mode; int action, abandoned; } cases[] = {
        {RESOLVE_TCP, 3, 1}, {RESOLVE_UDP, 2, 1},
        {RESOLVE_TCP, 2, 0}, {RESOLVE_TCP, 4, 0}
    };
    struct addrinfo hints = {0};
    hints.ai_family = AF_INET;
    hints.ai_flags = AI_NUMERICSERV;
    for (unsigned int i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        reset_held_dns();
        socket_t control[2], replacement[2] = {INVALID_FD, INVALID_FD};
        control_pair(control);
        socket_t old_control = control[0];
        resolver_setup_control = control[0];
        resolver_setup_peer = control[1];
        resolver_entry_delay = 1;
        resolver_entry_advance_seconds = 0; /* The original budget remains valid. */
        resolver_entry_close_action = cases[i].action;
        resolver_entry_keep_blocked = cases[i].abandoned;
        atomic_store_explicit(&resolver_entry_started, 0, memory_order_relaxed);
        atomic_store_explicit(&resolver_entry_calls, 0, memory_order_relaxed);
        atomic_store_explicit(&resolver_entry_release, 0, memory_order_relaxed);
        hints.ai_socktype = cases[i].mode == RESOLVE_TCP ? SOCK_STREAM : SOCK_DGRAM;
        uint64_t deadline_ms = monotonic_milliseconds() + 5000;
        struct addrinfo *addresses = NULL;
        int error = resolve_target(cases[i].abandoned ? "held.test" : "127.0.0.1", "80",
                                    &hints, &addresses, deadline_ms, control[0], cases[i].mode);
        assert(remaining_milliseconds(deadline_ms));
        if (cases[i].abandoned) {
            assert(error == EAI_AGAIN && addresses == NULL);
            assert(atomic_load_explicit(&active_resolvers, memory_order_acquire) == 1);
            assert(atomic_load_explicit(&resolver_entry_calls, memory_order_relaxed) == 0);
            /* The worker's remaining reference must be enough: close the caller
               socket and keep a new healthy connection open before it resumes. */
            close_socket(control[0]);
            control[0] = INVALID_FD;
            control_pair(replacement);
        }
        atomic_store_explicit(&release_held_dns, 1, memory_order_release);
        atomic_store_explicit(&resolver_entry_release, 1, memory_order_release);
        wait_for_resolvers();
        unsigned int calls = atomic_load_explicit(&resolver_entry_calls, memory_order_relaxed);
        resolver_entry_delay = resolver_entry_close_action = resolver_entry_keep_blocked = 0;
        printf("Resolver abandoned entry: mode=%d action=%d abandoned=%d calls=%u reused=%d\n",
               cases[i].mode, cases[i].action, cases[i].abandoned, calls,
               old_control == replacement[0] || old_control == replacement[1]);
        fflush(stdout);
        if (cases[i].abandoned) {
            assert(calls == 0);
            assert(atomic_load_explicit(&held_dns_calls, memory_order_relaxed) == 0);
        } else {
            assert(error == 0 && addresses != NULL && calls == 1);
            freeaddrinfo(addresses);
            if (cases[i].action == 4) {
                char payload[sizeof(resolver_setup_payload)];
                assert(recv_all(control[0], (unsigned char *)payload,
                                 sizeof(resolver_setup_payload) - 1,
                                 monotonic_milliseconds() + 1000));
                assert(!memcmp(payload, resolver_setup_payload, sizeof(resolver_setup_payload) - 1));
            }
            assert(wait_for_io(control[0], POLLIN, monotonic_milliseconds() + 1000));
            char eof;
            assert(recv(control[0], &eof, 1, 0) == 0);
        }
        assert(resolver_setup_job == NULL);
#ifdef _WIN32
        assert(WaitForSingleObject(failed_resolver_event, 0) == WAIT_FAILED);
        assert(GetLastError() == ERROR_INVALID_HANDLE);
#else
        for (int j = 0; j < 2; ++j) {
            assert(fcntl(failed_resolver_pipe[j], F_GETFD) == -1);
            assert(errno == EBADF);
        }
#endif
        if (control[0] != INVALID_FD) close_socket(control[0]);
        if (resolver_setup_peer != INVALID_FD) close_socket(resolver_setup_peer);
        if (replacement[0] != INVALID_FD) {
            close_socket(replacement[0]);
            close_socket(replacement[1]);
        }
        resolver_setup_control = resolver_setup_peer = INVALID_FD;
        assert(resolve_target("127.0.0.1", "80", &hints, &addresses,
                              monotonic_milliseconds() + 1000, INVALID_FD, RESOLVE_TCP) == 0);
        freeaddrinfo(addresses);
        wait_for_resolvers();
    }
    reset_held_dns();
#ifdef _WIN32
    WSACleanup();
#endif
    puts("Resolver abandonment checks passed (unexpired budget, TCP reset, UDP close, caller socket reuse, TCP FIN/data preserved, notification/job cleanup, recovery).");
}

static void test_resolver_wait_deadline(void) {
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    wait_for_resolvers();
    for (int mode = RESOLVE_TCP; mode <= RESOLVE_UDP; ++mode) {
        for (int expired = 0; expired <= 1; ++expired) {
            socket_t control[2];
            control_pair(control);
            struct addrinfo hints = {0}, *addresses = NULL;
            hints.ai_family = AF_INET;
            hints.ai_socktype = mode == RESOLVE_TCP ? SOCK_STREAM : SOCK_DGRAM;
            hints.ai_flags = AI_NUMERICSERV;
            resolver_wait_advance = expired ? 2 : 1;
            resolver_wait_triggers = 0;
            int result = resolve_target("127.0.0.1", "80", &hints, &addresses,
                                         monotonic_milliseconds() + (expired ? 1000 : 3000),
                                         control[0], (enum resolver_control_mode)mode);
            assert(resolver_wait_triggers == 1);
            assert(result == (expired ? EAI_AGAIN : 0));
            assert((addresses != NULL) == !expired);
            if (addresses) freeaddrinfo(addresses);
            wait_for_resolvers();
            atomic_store_explicit(&clock_advance_seconds, 0, memory_order_relaxed);
            close_socket(control[0]);
            close_socket(control[1]);
        }
    }
    /* DNS has a shorter budget than this still-live UDP association. */
    struct udp_destination destinations[UDP_DESTINATION_LIMIT] = {0};
    struct udp_dns_entry cache[UDP_DNS_CACHE_LIMIT] = {0};
    socket_t ipv4 = INVALID_FD, ipv6 = INVALID_FD;
    unsigned char packet[] = {0, 0, 0, 3, 4, 'l', 'a', 't', 'e', 0, 80};
    fake_dns = 1;
    resolver_wait_advance = CONNECT_TIMEOUT_SECONDS + 1;
    resolver_wait_triggers = 0;
    assert(!forward_udp_request(packet, sizeof(packet), &ipv4, &ipv6, destinations, cache,
                                 monotonic_milliseconds() + 5000, INVALID_FD));
    assert(resolver_wait_triggers == 1);
    assert(ipv4 == INVALID_FD && ipv6 == INVALID_FD);
    for (unsigned int i = 0; i < UDP_DESTINATION_LIMIT; ++i)
        assert(destinations[i].expires_at_ms == 0);
    for (unsigned int i = 0; i < UDP_DNS_CACHE_LIMIT; ++i)
        assert(cache[i].expires_at_ms == 0);
    wait_for_resolvers();
    fake_dns = 0;
    atomic_store_explicit(&clock_advance_seconds, 0, memory_order_relaxed);
    struct addrinfo hints = {0}, *addresses = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    assert(resolve_target("127.0.0.1", "80", &hints, &addresses,
                          monotonic_milliseconds() + 1000, INVALID_FD, RESOLVE_TCP) == 0);
    freeaddrinfo(addresses);
    wait_for_resolvers();
#ifdef _WIN32
    WSACleanup();
#endif
    puts("Resolver wait checks passed (late TCP/UDP notification, no UDP send/grant/cache, slots reclaimed, recovery).");
}

static void test_resolver_deadline_and_limit(void) {
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#endif
    wait_for_resolvers();
    struct addrinfo hints = {0}, *addresses = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICSERV;
    for (unsigned int i = 0; i < MAX_RESOLVERS; ++i) {
        assert(resolve_target("held.test", "80", &hints, &addresses,
                              monotonic_milliseconds() + 50, INVALID_FD, RESOLVE_TCP) == EAI_AGAIN);
        assert(addresses == NULL);
    }
    assert(atomic_load_explicit(&active_resolvers, memory_order_acquire) == MAX_RESOLVERS);
    uint64_t start = monotonic_milliseconds();
    assert(resolve_target("held.test", "80", &hints, &addresses,
                          start + 50, INVALID_FD, RESOLVE_TCP) == EAI_AGAIN);
    assert(monotonic_milliseconds() - start >= 40 && monotonic_milliseconds() - start < 250);
#ifdef _WIN32
    HANDLE releaser = CreateThread(NULL, 0, release_dns_thread, NULL, 0, NULL);
    assert(releaser != NULL);
#else
    pthread_t releaser;
    assert(pthread_create(&releaser, NULL, release_dns_thread, NULL) == 0);
#endif
    /* A caller queued at capacity succeeds when earlier timed-out jobs finish. */
    start = monotonic_milliseconds();
    assert(resolve_target("127.0.0.1", "80", &hints, &addresses,
                          start + 1000, INVALID_FD, RESOLVE_TCP) == 0);
    assert(monotonic_milliseconds() - start >= 40);
    assert(addresses != NULL);
    freeaddrinfo(addresses);
    wait_for_resolvers();
    assert(atomic_load_explicit(&held_dns_calls, memory_order_relaxed) == MAX_RESOLVERS);
    assert(atomic_load_explicit(&held_dns_freed, memory_order_relaxed) == MAX_RESOLVERS);
    for (int failure = 1; failure <= 3; ++failure) {
        resolver_setup_failure = failure;
        int error = resolve_target("127.0.0.1", "80", &hints, &addresses,
                                    monotonic_milliseconds() + 1000, INVALID_FD, RESOLVE_TCP);
        assert(error == (failure == 1 ? EAI_MEMORY : EAI_AGAIN));
        assert(addresses == NULL);
        assert(atomic_load_explicit(&active_resolvers, memory_order_acquire) == 0);
        if (failure == 3) {
#ifdef _WIN32
            assert(failed_resolver_event != NULL);
            assert(WaitForSingleObject(failed_resolver_event, 0) == WAIT_FAILED);
#else
            for (int i = 0; i < 2; ++i) {
                assert(fcntl(failed_resolver_pipe[i], F_GETFD) == -1);
                assert(errno == EBADF);
            }
#endif
        }
        resolver_setup_failure = 0;
        assert(resolve_target("127.0.0.1", "80", &hints, &addresses,
                              monotonic_milliseconds() + 1000, INVALID_FD, RESOLVE_TCP) == 0);
        freeaddrinfo(addresses);
        wait_for_resolvers();
    }
#ifdef _WIN32
    assert(WaitForSingleObject(releaser, 1000) == WAIT_OBJECT_0);
    CloseHandle(releaser);
    WSACleanup();
#else
    assert(pthread_join(releaser, NULL) == 0);
#endif
    puts("Resolver checks passed (deadlines, job limit, queuing, cleanup, setup failures, recovery).");
}

static void test_connection_fallback(void) {
#ifdef _WIN32
    WSADATA winsock;
    assert(WSAStartup(MAKEWORD(2, 2), &winsock) == 0);
#else
    signal(SIGPIPE, SIG_IGN);
#endif
    socket_t listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    assert(listener != INVALID_FD);
    struct sockaddr_in local = {0};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(TEST_LOOPBACK_IP);
    assert(bind(listener, (struct sockaddr *)&local, sizeof(local)) == 0);
    assert(listen(listener, 8) == 0);
    socklen_t length = sizeof(local);
    assert(getsockname(listener, (struct sockaddr *)&local, &length) == 0);
    socket_t ipv6 = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    int have_ipv6 = ipv6 != INVALID_FD;
    if (have_ipv6) close_socket(ipv6);
    memset(connect_addresses, 0, sizeof(connect_addresses));
    memset(connect_endpoints, 0, sizeof(connect_endpoints));
    for (unsigned int i = 0; i < 3; ++i) {
        if (i < 2 && have_ipv6) {
            struct sockaddr_in6 *endpoint = (struct sockaddr_in6 *)&connect_endpoints[i];
            endpoint->sin6_family = AF_INET6;
            assert(inet_pton(AF_INET6, "::1", &endpoint->sin6_addr) == 1);
            endpoint->sin6_port = local.sin_port;
        } else {
            memcpy(&connect_endpoints[i], &local, sizeof(local));
            if (i < 2)
                ((struct sockaddr_in *)&connect_endpoints[i])->sin_addr.s_addr =
                    htonl(TEST_LOOPBACK_IP + i + 1);
        }
        connect_addresses[i].ai_family = connect_endpoints[i].ss_family;
        connect_addresses[i].ai_addr = (struct sockaddr *)&connect_endpoints[i];
        connect_addresses[i].ai_addrlen = address_length(&connect_endpoints[i]);
        if (i < 2) connect_addresses[i].ai_next = &connect_addresses[i + 1];
    }
    char port[6];
    snprintf(port, sizeof(port), "%u", (unsigned int)ntohs(local.sin_port));
    unsigned char status;
    reset_connect_test(1);
    uint64_t start = monotonic_milliseconds();
    socket_t target = connect_target("fallback.test", port, NULL, &status, INVALID_FD);
    uint64_t elapsed = monotonic_milliseconds() - start;
    assert(target != INVALID_FD && status == 0);
    assert(elapsed >= 200 && elapsed < CONNECT_TIMEOUT_SECONDS * 1000);
    assert(connect_calls == (have_ipv6 ? 2u : 3u));
    assert(connect_families[0] == (have_ipv6 ? AF_INET6 : AF_INET));
    assert(connect_families[have_ipv6 ? 1 : 2] == AF_INET);
    assert(slow_closed == slow_count && slow_count > 0);
    /* The returned socket must actually carry data, not just have SO_ERROR == 0. */
    socket_t accepted = accept(listener, NULL, NULL);
    assert(accepted != INVALID_FD);
    assert(set_nonblocking(accepted, 1));
    assert(send(target, "ok", 2, 0) == 2);
    unsigned char payload[2];
    assert(recv_all(accepted, payload, 2, monotonic_milliseconds() + 1000));
    assert(memcmp(payload, "ok", 2) == 0);
    close_socket(accepted);
    close_socket(target);

    for (int stage = 0; stage < 2; ++stage) {
        reset_connect_test(1);
        expired_connect_socket = INVALID_FD;
        expire_connect_ready = stage == 0;
        expire_connect_result = stage == 1;
        target = connect_target("fallback.test", port, NULL, &status, INVALID_FD);
        if (target != INVALID_FD)
            fprintf(stderr, "Expired connection stage %d accepted a socket\n", stage);
        assert(target == INVALID_FD);
        assert(status == 4 && slow_closed == slow_count);
        assert(expire_connect_ready == 0 && expire_connect_result == 0);
        /* Verify the cancelled candidate directly without waiting in accept. */
        int socket_type;
        socklen_t socket_type_length = sizeof(socket_type);
        assert(expired_connect_socket != INVALID_FD);
        assert(getsockopt(expired_connect_socket, SOL_SOCKET, SO_TYPE,
                          (char *)&socket_type, &socket_type_length) != 0);
#ifdef _WIN32
        assert(socket_error() == WSAENOTSOCK);
#else
        assert(socket_error() == EBADF);
#endif
        assert(atomic_load_explicit(&clock_advance_seconds, memory_order_relaxed) ==
               CONNECT_TIMEOUT_SECONDS + 1);
        wait_for_resolvers();
        atomic_store_explicit(&clock_advance_seconds, 0, memory_order_relaxed);
    }

    reset_connect_test(2);
    start = monotonic_milliseconds();
    assert(connect_target("fallback.test", port, NULL, &status, INVALID_FD) == INVALID_FD);
    elapsed = monotonic_milliseconds() - start;
    assert(status == 4 && connect_calls == 3);
    assert(elapsed >= 900 && elapsed < 2000); /* One budget, not one per address. */
    assert(slow_closed == slow_count && slow_count == 3);
    assert(connect_waits < 20); /* Sleeping candidates must not cause a busy loop. */

    reset_connect_test(2);
    start = monotonic_milliseconds();
    assert(connect_target("slow-fallback.test", port, NULL, &status, INVALID_FD) == INVALID_FD);
    elapsed = monotonic_milliseconds() - start;
    assert(status == 4 && elapsed >= 900 && elapsed < 1500);
    assert(connect_calls > 0 && connect_calls < 3 && slow_closed == slow_count);

    reset_connect_test(3);
    assert(connect_target("fallback.test", port, NULL, &status, INVALID_FD) == INVALID_FD);
    assert(status == 5 && connect_calls == 3 && slow_closed == 3);

    reset_connect_test(4);
    struct sockaddr_storage numeric = {0};
    memcpy(&numeric, &local, sizeof(local));
    unsigned int before = resolutions;
    assert(connect_target(NULL, NULL, &numeric, &status, INVALID_FD) == INVALID_FD);
    assert(status == 2 && connect_calls == 1 && resolutions == before);
    fake_connect = 0;
    socket_t control[2];
    control_pair(control);
    reset_connect_test(2);
    struct control_closer closer = {.peer = control[1], .abortive = 1, .wait_connect = 1};
#ifdef _WIN32
    HANDLE resetter = CreateThread(NULL, 0, close_control_thread, &closer, 0, NULL);
    assert(resetter != NULL);
#else
    pthread_t resetter;
    assert(pthread_create(&resetter, NULL, close_control_thread, &closer) == 0);
#endif
    start = monotonic_milliseconds();
    assert(connect_target("fallback.test", port, NULL, &status, control[0]) == INVALID_FD);
    assert(status == 4 && monotonic_milliseconds() - start < 500);
    assert(connect_calls > 0 && slow_closed == slow_count);
#ifdef _WIN32
    assert(WaitForSingleObject(resetter, 1000) == WAIT_OBJECT_0);
    CloseHandle(resetter);
#else
    assert(pthread_join(resetter, NULL) == 0);
#endif
    assert(closer.peer == INVALID_FD);
    close_socket(control[0]);
    fake_connect = 0;
    close_socket(listener);
#ifdef _WIN32
    WSACleanup();
#endif
    puts("TCP fallback checks passed (slow candidates, shared deadline, expired readiness/results, cleanup, errors, client reset).");
}

int main(int argc, char **argv) {
    if (argc > 1 && (!strcmp(argv[1], "--fail-client-setup") ||
                    !strcmp(argv[1], "--short-tcp-io"))) {
        fail_client_setup = !strcmp(argv[1], "--fail-client-setup");
        short_tcp_io = !strcmp(argv[1], "--short-tcp-io");
        --argc;
        for (int i = 1; i < argc; ++i) argv[i] = argv[i + 1];
        argv[argc] = NULL;
    }
    if (argc == 2 && !strcmp(argv[1], "--test-internals")) {
        setvbuf(stdout, NULL, _IOLBF, 0);
        test_reply_without_bound_endpoint();
        test_io_completion_deadlines();
        test_dns_cache();
        puts("UDP DNS checks passed (100 literals, zero resolutions; 100 case variants, one resolution; syntax, TTL, ports, failures).");
        test_udp_destination_lifetime();
        test_udp_completion_deadlines();
#if defined(_WIN32) || defined(__APPLE__)
        test_udp_binding_failures();
#endif
        test_udp_control_fairness();
        test_udp_control_backlog();
        test_expired_ready_events();
        test_relay_first_send();
        test_relay_completion_deadlines();
        test_connection_fallback();
        test_resolver_setup_cancellation();
#ifndef _WIN32
        test_resolver_positive_pipe();
#endif
        test_resolver_delayed_entry();
        test_resolver_abandoned_entry();
        test_resolver_wait_deadline();
        test_resolver_deadline_and_limit();
        test_resolver_control_close();
        test_resolver_tcp_reset();
        return 0;
    }
    return tinysocks_main(argc, argv);
}
