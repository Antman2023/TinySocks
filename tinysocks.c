#define _POSIX_C_SOURCE 200112L

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET socket_t;
#define INVALID_FD INVALID_SOCKET
#define close_socket closesocket
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef int socket_t;
#define INVALID_FD (-1)
#define close_socket close
#endif

#include <stdio.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <string.h>
#include <time.h>

#ifndef HANDSHAKE_TIMEOUT_SECONDS
#define HANDSHAKE_TIMEOUT_SECONDS 15
#endif
#ifndef CONNECT_TIMEOUT_SECONDS
#define CONNECT_TIMEOUT_SECONDS 10
#endif
#define UDP_BUFFER_SIZE 65536
#define UDP_DESTINATION_LIMIT 64
#define UDP_DESTINATION_TTL_SECONDS 60
#define UDP_DNS_CACHE_LIMIT 8
#define UDP_DNS_CACHE_TTL_SECONDS 60
#define CONNECT_FALLBACK_DELAY_MS 250
#define CONNECT_PENDING_LIMIT 8
#define TCP_PEER_CHECK_INTERVAL_MS 50

#ifndef MAX_CLIENTS
#define MAX_CLIENTS 64
#endif
#ifndef MAX_RESOLVERS
#define MAX_RESOLVERS 8
#endif
#ifndef IDLE_TIMEOUT_SECONDS
#define IDLE_TIMEOUT_SECONDS 300
#endif

_Static_assert(MAX_CLIENTS > 0 && MAX_CLIENTS <= UINT_MAX, "MAX_CLIENTS is out of range");
_Static_assert(MAX_RESOLVERS > 0 && MAX_RESOLVERS <= UINT_MAX, "MAX_RESOLVERS is out of range");
_Static_assert(HANDSHAKE_TIMEOUT_SECONDS > 0 && HANDSHAKE_TIMEOUT_SECONDS <= INT_MAX / 1000,
               "HANDSHAKE_TIMEOUT_SECONDS is out of range");
_Static_assert(CONNECT_TIMEOUT_SECONDS > 0 && CONNECT_TIMEOUT_SECONDS <= INT_MAX / 1000,
               "CONNECT_TIMEOUT_SECONDS is out of range");
_Static_assert(IDLE_TIMEOUT_SECONDS > 0 && IDLE_TIMEOUT_SECONDS <= INT_MAX / 1000,
               "IDLE_TIMEOUT_SECONDS is out of range");

#ifdef _WIN32
typedef WSAPOLLFD pollfd_t;
#else
typedef struct pollfd pollfd_t;
#endif

static atomic_uint active_clients = ATOMIC_VAR_INIT(0);
static atomic_uint active_resolvers = ATOMIC_VAR_INIT(0);

static int reserve_slot(atomic_uint *counter, unsigned int limit) {
    unsigned int count = atomic_load_explicit(counter, memory_order_relaxed);
    while (count < limit) {
        if (atomic_compare_exchange_weak_explicit(counter, &count, count + 1,
                                                  memory_order_relaxed, memory_order_relaxed))
            return 1;
    }
    return 0;
}

static int reserve_client(void) {
    return reserve_slot(&active_clients, MAX_CLIENTS);
}

static int poll_sockets(pollfd_t *fds, unsigned int count, int timeout_ms) {
#ifdef _WIN32
    return WSAPoll(fds, (ULONG)count, timeout_ms);
#else
    return poll(fds, (nfds_t)count, timeout_ms);
#endif
}

static uint64_t monotonic_milliseconds(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) == 0)
        return (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
    return (uint64_t)time(NULL) * 1000;
#endif
}

static int socket_error(void) {
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

static int interrupted(int error) {
#ifdef _WIN32
    return error == WSAEINTR;
#else
    return error == EINTR;
#endif
}

static int would_block(int error) {
#ifdef _WIN32
    return error == WSAEWOULDBLOCK;
#else
    return error == EAGAIN || error == EWOULDBLOCK;
#endif
}

/* Errors for a pending client must not stop the listening socket. */
static int accept_retry_delay(int error) {
    if (interrupted(error) || would_block(error)) return 0;
#ifdef _WIN32
    if (error == WSAECONNRESET || error == WSAECONNABORTED) return 0;
    if (error == WSAEMFILE || error == WSAENOBUFS || error == WSAENETDOWN) return 100;
#else
    if (error == ECONNABORTED) return 0;
#ifdef __linux__
    if (error == EPROTO || error == ENOPROTOOPT || error == EHOSTDOWN ||
        error == ENONET || error == EHOSTUNREACH || error == EOPNOTSUPP ||
        error == ENETUNREACH) return 0;
#endif
    if (error == EMFILE || error == ENFILE || error == ENOBUFS ||
        error == ENOMEM || error == ENETDOWN) return 100;
#endif
    return -1;
}

static void retry_pause(int milliseconds) {
    if (!milliseconds) return;
#ifdef _WIN32
    Sleep((DWORD)milliseconds);
#else
    struct timespec delay = {milliseconds / 1000, (milliseconds % 1000) * 1000000L};
    while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {}
#endif
}

static int remaining_milliseconds(uint64_t deadline_ms) {
    uint64_t now = monotonic_milliseconds();
    if (now >= deadline_ms) return 0;
    uint64_t remaining = deadline_ms - now;
    return remaining > INT_MAX ? INT_MAX : (int)remaining;
}

/* Winsock must reserve receiving endpoints before explicit or implicit bind. */
static int set_exclusive_address_use(socket_t fd) {
#ifdef _WIN32
    int exclusive = 1;
    return setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                      (const char *)&exclusive, sizeof(exclusive)) == 0;
#else
    (void)fd;
    return 1;
#endif
}

static int set_udp_socket_options(socket_t fd) {
    if (!set_exclusive_address_use(fd)) return 0;
#ifdef __APPLE__
    /* Darwin's UDP send space is also its maximum datagram size (default 9 KiB).
       Allow full packets without reducing a larger system-configured capacity. */
    int capacity;
    socklen_t length = (socklen_t)sizeof(capacity);
    if (getsockopt(fd, SOL_SOCKET, SO_SNDBUF, (char *)&capacity, &length) != 0) return 0;
    if (capacity < UDP_BUFFER_SIZE) {
        capacity = UDP_BUFFER_SIZE;
        if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF,
                       (const char *)&capacity, sizeof(capacity)) != 0) return 0;
    }
#endif
    return 1;
}

static int set_nonblocking(socket_t fd, int enabled) {
#ifdef _WIN32
    u_long mode = enabled ? 1 : 0;
    return ioctlsocket(fd, FIONBIO, &mode) == 0;
#else
    int flags = fcntl(fd, F_GETFL, 0);
    return flags >= 0 && fcntl(fd, F_SETFL,
                               enabled ? flags | O_NONBLOCK : flags & ~O_NONBLOCK) == 0;
#endif
}

static int wait_for_connect(pollfd_t *fds, unsigned int count, int timeout_ms) {
#ifdef _WIN32
    /* select reports failed connections in the exception set on older Winsock too. */
    fd_set writable, failed;
    FD_ZERO(&writable);
    FD_ZERO(&failed);
    for (unsigned int i = 0; i < count; ++i) {
        FD_SET(fds[i].fd, &writable);
        FD_SET(fds[i].fd, &failed);
        fds[i].revents = 0;
    }
    struct timeval timeout = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    int ready = select(0, NULL, &writable, &failed, &timeout);
    if (ready > 0)
        for (unsigned int i = 0; i < count; ++i)
            if (FD_ISSET(fds[i].fd, &writable) || FD_ISSET(fds[i].fd, &failed))
                fds[i].revents = POLLOUT;
    return ready;
#else
    return poll_sockets(fds, count, timeout_ms);
#endif
}

static int wait_for_io(socket_t fd, short events, uint64_t deadline_ms) {
    for (;;) {
        int timeout_ms = remaining_milliseconds(deadline_ms);
        if (!timeout_ms) return 0;
        pollfd_t pending = {fd, events, 0};
        int ready = poll_sockets(&pending, 1, timeout_ms);
        if (ready > 0) return (pending.revents & (events | POLLERR | POLLHUP)) != 0;
        if (ready == 0 || !interrupted(socket_error())) return 0;
    }
}

/* Ignore a finite receive-queue snapshot before yielding to other work. */
static int udp_control_open_buffered(socket_t client, uint64_t deadline_ms,
                                      char *ignored, size_t capacity) {
    if (client == INVALID_FD) return 1;
    size_t pending = capacity;
    int snapshotted = 0;
    while (remaining_milliseconds(deadline_ms)) {
        int peek = snapshotted && pending == 0;
        size_t length = peek ? 1 : pending < capacity ? pending : capacity;
        int count = recv(client, ignored, (int)length, peek ? MSG_PEEK : 0);
        if (count == 0) return 0;
        if (count < 0) {
            int error = socket_error();
            if (interrupted(error)) continue;
            return would_block(error);
        }
        if (peek) return 1; /* New bytes can wait; EOF and errors above end the association. */
        if (snapshotted) {
            pending -= (size_t)count;
            continue;
        }
        /* Drain the bytes already available, then yield even if new data arrives.
           Empty control sockets still need only the first nonblocking recv. */
        for (;;) {
            if (!remaining_milliseconds(deadline_ms)) return 0;
#ifdef _WIN32
            u_long queued = 0;
            int result = ioctlsocket(client, FIONREAD, &queued);
#else
            int queued = 0;
            int result = ioctl(client, FIONREAD, &queued);
            if (!result && queued < 0) return 0;
#endif
            if (!result) {
                pending = (size_t)queued;
                snapshotted = 1;
                break;
            }
            if (!interrupted(socket_error())) return 0;
        }
    }
    return 0;
}

/* DNS checks must preserve the datagram already waiting in the packet buffer. */
static int udp_control_open(socket_t client, uint64_t deadline_ms) {
    char ignored[1024];
    return udp_control_open_buffered(client, deadline_ms, ignored, sizeof(ignored));
}

/* FIN is valid for TCP, and queued payload belongs to the relay. Some
   providers expose resets only through recv, even while SO_ERROR remains zero. */
static int tcp_socket_open(socket_t fd) {
    if (fd == INVALID_FD) return 1;
    for (;;) {
        int error = 0;
        socklen_t length = (socklen_t)sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&error, &length) == 0) {
            if (error) return 0;
            break;
        }
        if (!interrupted(socket_error())) return 0;
    }
    char pending;
    for (;;) {
        int count = recv(fd, &pending, 1, MSG_PEEK);
        if (count >= 0) return 1; /* Data and EOF are both preserved for relay. */
        int error = socket_error();
        if (!interrupted(error)) return would_block(error);
    }
}

enum resolver_control_mode { RESOLVE_TCP, RESOLVE_UDP };

static int resolver_control_open(socket_t control, enum resolver_control_mode mode,
                                  uint64_t deadline_ms) {
    return mode == RESOLVE_UDP ? udp_control_open(control, deadline_ms)
                               : tcp_socket_open(control);
}

/* Setup can outlast its budget or a control connection; recheck before launch. */
static int resolver_can_start(socket_t control, enum resolver_control_mode mode,
                               uint64_t deadline_ms) {
    return remaining_milliseconds(deadline_ms) &&
           resolver_control_open(control, mode, deadline_ms) &&
           remaining_milliseconds(deadline_ms);
}

struct resolver_job {
    char host[256], port[6];
    struct addrinfo hints, *addresses;
    int error;
    uint64_t deadline_ms, completed_at_ms;
    atomic_uint references;
    atomic_int completed, cancelled;
#ifdef _WIN32
    HANDLE ready;
#else
    int ready[2];
#endif
};

static void release_resolver_job(struct resolver_job *job) {
    if (atomic_fetch_sub_explicit(&job->references, 1, memory_order_acq_rel) != 1) return;
    if (job->addresses) freeaddrinfo(job->addresses);
#ifdef _WIN32
    if (job->ready) CloseHandle(job->ready);
#else
    if (job->ready[0] >= 0) close(job->ready[0]);
    if (job->ready[1] >= 0) close(job->ready[1]);
#endif
    free(job);
}

#ifdef _WIN32
static DWORD WINAPI resolver_thread(LPVOID argument) {
#else
static void *resolver_thread(void *argument) {
#endif
    struct resolver_job *job = argument;
    /* A newly created worker may run after its caller expires or stops waiting. */
    job->error = EAI_AGAIN;
    if (!atomic_load_explicit(&job->cancelled, memory_order_acquire) &&
        remaining_milliseconds(job->deadline_ms))
        job->error = getaddrinfo(job->host, job->port, &job->hints, &job->addresses);
    job->completed_at_ms = monotonic_milliseconds();
    atomic_store_explicit(&job->completed, 1, memory_order_release);
#ifdef _WIN32
    SetEvent(job->ready);
#else
    /* The worker retains both pipe ends, even if its caller has timed out. */
    char notification = 0;
    while (write(job->ready[1], &notification, 1) < 0 && errno == EINTR) {}
#endif
    release_resolver_job(job);
    /* Timed-out callers cannot open more jobs while their resolver still runs. */
    atomic_fetch_sub_explicit(&active_resolvers, 1, memory_order_release);
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

static int wait_for_resolver(struct resolver_job *job, socket_t control,
                               enum resolver_control_mode mode, uint64_t deadline_ms) {
#ifdef _WIN32
    if (mode == RESOLVE_TCP || control == INVALID_FD) {
        for (;;) {
            int remaining_ms = remaining_milliseconds(deadline_ms);
            if (!remaining_ms || !tcp_socket_open(control)) return 0;
            /* Close notifications can wait behind unread data or an earlier FIN.
               Bound checks so queued data/EOF cannot cause a readiness spin. */
            if (control != INVALID_FD && remaining_ms > TCP_PEER_CHECK_INTERVAL_MS)
                remaining_ms = TCP_PEER_CHECK_INTERVAL_MS;
            DWORD ready = WaitForSingleObject(job->ready, (DWORD)remaining_ms);
            if (ready == WAIT_OBJECT_0) return 1;
            if (ready != WAIT_TIMEOUT) return 0;
        }
    }
    WSAEVENT control_ready = WSACreateEvent();
    if (control_ready == WSA_INVALID_EVENT) return 0;
    if (WSAEventSelect(control, control_ready, FD_READ | FD_CLOSE) != 0) {
        WSACloseEvent(control_ready);
        return 0;
    }
    HANDLE events[2] = {job->ready, control_ready};
    int completed = 0;
    for (;;) {
        if (!udp_control_open(control, deadline_ms)) break;
        int remaining_ms = remaining_milliseconds(deadline_ms);
        if (!remaining_ms) break;
        DWORD ready = WaitForMultipleObjects(2, events, FALSE, (DWORD)remaining_ms);
        if (ready == WAIT_OBJECT_0) {
            completed = 1;
            break;
        }
        if (ready != WAIT_OBJECT_0 + 1) break;
        WSANETWORKEVENTS network;
        if (WSAEnumNetworkEvents(control, control_ready, &network) != 0 ||
            (network.lNetworkEvents & FD_CLOSE)) break;
    }
    /* Stop socket notifications before releasing their event handle. */
    WSAEventSelect(control, NULL, 0);
    WSACloseEvent(control_ready);
    return completed;
#else
    for (;;) {
        if (!resolver_control_open(control, mode, deadline_ms)) return 0;
        int remaining_ms = remaining_milliseconds(deadline_ms);
        if (!remaining_ms) return 0;
        int udp = mode == RESOLVE_UDP && control != INVALID_FD;
        if (mode == RESOLVE_TCP && control != INVALID_FD &&
            remaining_ms > TCP_PEER_CHECK_INTERVAL_MS)
            remaining_ms = TCP_PEER_CHECK_INTERVAL_MS;
        pollfd_t pending[2] = {{job->ready[0], POLLIN, 0}, {control, POLLIN, 0}};
        unsigned int count = udp ? 2 : 1;
        int ready = poll_sockets(pending, count, remaining_ms);
        if (ready < 0 && interrupted(socket_error())) continue;
        if (ready < 0) return 0;
        if (ready == 0) continue;
        /* A simultaneous close takes priority over a completed DNS result. */
        if (count == 2 && pending[1].revents &&
            !udp_control_open(control, deadline_ms)) return 0;
        if (pending[0].revents) return (pending[0].revents & POLLIN) != 0;
    }
#endif
}

static int resolve_target(const char *host, const char *port, const struct addrinfo *hints,
                           struct addrinfo **addresses, uint64_t deadline_ms,
                           socket_t control, enum resolver_control_mode mode) {
    *addresses = NULL;
    if (strlen(host) >= 256 || strlen(port) >= 6) return EAI_NONAME;
    /* Queue callers within their existing budget instead of rejecting DNS bursts. */
    uint64_t next_tcp_check_ms = 0;
    for (;;) {
        int remaining_ms = remaining_milliseconds(deadline_ms);
        if (!remaining_ms) return EAI_AGAIN;
        if (mode == RESOLVE_UDP) {
            if (!udp_control_open(control, deadline_ms)) return EAI_AGAIN;
        } else if (control != INVALID_FD) {
            uint64_t now = monotonic_milliseconds();
            if (now >= next_tcp_check_ms) {
                if (!tcp_socket_open(control)) return EAI_AGAIN;
                next_tcp_check_ms = now + TCP_PEER_CHECK_INTERVAL_MS;
            }
        }
        if (reserve_slot(&active_resolvers, MAX_RESOLVERS)) break;
        retry_pause(remaining_ms < 5 ? remaining_ms : 5);
    }
    /* A newly available slot is not permission to start work for a reset client. */
    if (!resolver_can_start(control, mode, deadline_ms)) {
        atomic_fetch_sub_explicit(&active_resolvers, 1, memory_order_relaxed);
        return EAI_AGAIN;
    }
    struct resolver_job *job = calloc(1, sizeof(*job));
    if (!job) {
        atomic_fetch_sub_explicit(&active_resolvers, 1, memory_order_relaxed);
        return EAI_MEMORY;
    }
    atomic_init(&job->references, 1);
    atomic_init(&job->completed, 0);
    atomic_init(&job->cancelled, 0);
    strcpy(job->host, host);
    strcpy(job->port, port);
    job->hints = *hints;
    job->deadline_ms = deadline_ms;
#ifdef _WIN32
    job->ready = CreateEvent(NULL, TRUE, FALSE, NULL);
    if (!job->ready || !resolver_can_start(control, mode, deadline_ms)) goto failed;
    atomic_store_explicit(&job->references, 2, memory_order_relaxed);
    HANDLE thread = CreateThread(NULL, 0, resolver_thread, job, 0, NULL);
    if (!thread) {
        atomic_store_explicit(&job->references, 1, memory_order_relaxed);
        goto failed;
    }
    CloseHandle(thread);
#else
    job->ready[0] = job->ready[1] = -1;
    /* Some MIPS libc wrappers return a valid descriptor instead of zero. */
    if (pipe(job->ready) < 0 ||
        fcntl(job->ready[0], F_SETFD, FD_CLOEXEC) != 0 ||
        fcntl(job->ready[1], F_SETFD, FD_CLOEXEC) != 0) goto failed;
    pthread_attr_t attributes;
    if (pthread_attr_init(&attributes) != 0) goto failed;
    int error = pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED);
    pthread_t thread;
    if (!error && !resolver_can_start(control, mode, deadline_ms)) error = EAGAIN;
    if (!error) {
        atomic_store_explicit(&job->references, 2, memory_order_relaxed);
        error = pthread_create(&thread, &attributes, resolver_thread, job);
    }
    pthread_attr_destroy(&attributes);
    if (error) {
        atomic_store_explicit(&job->references, 1, memory_order_relaxed);
        goto failed;
    }
#endif
    int completed = wait_for_resolver(job, control, mode, deadline_ms);
    if (!completed)
        atomic_store_explicit(&job->cancelled, 1, memory_order_release);
    int result = EAI_AGAIN;
    if (completed && resolver_control_open(control, mode, deadline_ms) &&
        atomic_load_explicit(&job->completed, memory_order_acquire) &&
        job->completed_at_ms < deadline_ms && remaining_milliseconds(deadline_ms)) {
        /* A timely worker result can still be observed after the caller expires. */
        result = job->error;
        if (!result) {
            *addresses = job->addresses;
            job->addresses = NULL;
        }
    }
    release_resolver_job(job);
    return result;
failed:
    release_resolver_job(job);
    atomic_fetch_sub_explicit(&active_resolvers, 1, memory_order_relaxed);
    return EAI_AGAIN;
}

static int send_all(socket_t fd, const unsigned char *data, size_t length,
                    uint64_t deadline_ms) {
    while (length != 0) {
        if (!remaining_milliseconds(deadline_ms)) return 0;
        int n = send(fd, (const char *)data, (int)length, 0);
        if (n <= 0) {
            if (n < 0) {
                int error = socket_error();
                if (interrupted(error)) continue;
                if (would_block(error) && wait_for_io(fd, POLLOUT, deadline_ms)) continue;
            }
            return 0;
        }
        data += n;
        length -= (size_t)n;
    }
    /* The final successful syscall may return after a delayed resumption. */
    return remaining_milliseconds(deadline_ms) != 0;
}

static int recv_all(socket_t fd, unsigned char *data, size_t length,
                    uint64_t deadline_ms) {
    while (length != 0) {
        if (!remaining_milliseconds(deadline_ms)) return 0;
        int n = recv(fd, (char *)data, (int)length, 0);
        if (n <= 0) {
            if (n < 0) {
                int error = socket_error();
                if (interrupted(error)) continue;
                if (would_block(error) && wait_for_io(fd, POLLIN, deadline_ms)) continue;
            }
            return 0;
        }
        data += n;
        length -= (size_t)n;
    }
    /* Completed request bytes must not renew an already expired budget. */
    return remaining_milliseconds(deadline_ms) != 0;
}

static int send_reply(socket_t client, unsigned char status, socket_t outbound) {
    unsigned char reply[4 + 16 + 2] = {5, status, 0, 1};
    size_t length = 10;
    if (status == 0) {
        struct sockaddr_storage local;
        socklen_t local_length = (socklen_t)sizeof(local);
        if (getsockname(outbound, (struct sockaddr *)&local, &local_length) != 0) {
            reply[1] = 1; /* A successful reply requires the bound endpoint. */
        } else if (local.ss_family == AF_INET) {
            const struct sockaddr_in *addr = (const struct sockaddr_in *)&local;
            memcpy(reply + 4, &addr->sin_addr, 4);
            memcpy(reply + 8, &addr->sin_port, 2);
        } else if (local.ss_family == AF_INET6) {
            const struct sockaddr_in6 *addr = (const struct sockaddr_in6 *)&local;
            reply[3] = 4;
            memcpy(reply + 4, &addr->sin6_addr, 16);
            memcpy(reply + 20, &addr->sin6_port, 2);
            length = 22;
        } else {
            reply[1] = 1;
        }
    }
    /* Resolution and connection precede a separate reply deadline. */
    uint64_t deadline_ms = monotonic_milliseconds() + HANDSHAKE_TIMEOUT_SECONDS * 1000;
    return send_all(client, reply, length, deadline_ms) && reply[1] == status;
}

static void normalize_ipv4_mapped(struct sockaddr_storage *address);
static socklen_t address_length(const struct sockaddr_storage *address);
static void set_address_port(struct sockaddr_storage *address, unsigned short port);

static unsigned char connect_error_status(int error) {
#ifdef _WIN32
    if (error == WSAEACCES) return 2;
    if (error == WSAENETUNREACH) return 3;
    if (error == WSAEHOSTUNREACH || error == WSAETIMEDOUT) return 4;
    if (error == WSAECONNREFUSED) return 5;
#else
    if (error == EACCES || error == EPERM) return 2;
    if (error == ENETUNREACH) return 3;
    if (error == EHOSTUNREACH || error == ETIMEDOUT) return 4;
    if (error == ECONNREFUSED) return 5;
#endif
    return 1;
}

/* Scan each family once, retaining the resolver's order within that family. */
static struct addrinfo *next_connect_address(struct addrinfo **cursor, int family) {
    while (*cursor) {
        struct addrinfo *address = *cursor;
        *cursor = address->ai_next;
        if (!address->ai_addr || (size_t)address->ai_addrlen > sizeof(struct sockaddr_storage))
            continue;
        struct sockaddr_storage endpoint = {0};
        memcpy(&endpoint, address->ai_addr, address->ai_addrlen);
        normalize_ipv4_mapped(&endpoint);
        if (endpoint.ss_family == family) return address;
    }
    return NULL;
}

static socket_t connect_target(const char *host, const char *port,
                               const struct sockaddr_storage *numeric,
                               unsigned char *status, socket_t client) {
    struct addrinfo hints;
    struct addrinfo *addresses = NULL;
    struct addrinfo numeric_address = {0};
    struct sockaddr_storage numeric_endpoint;
    socket_t result = INVALID_FD;
    /* Resolution and all connection attempts share this deadline. */
    uint64_t deadline_ms = monotonic_milliseconds() + CONNECT_TIMEOUT_SECONDS * 1000;
    if (!tcp_socket_open(client)) {
        *status = 4;
        return INVALID_FD;
    }
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_NUMERICSERV;
    if (numeric) {
        /* The SOCKS request already contains the binary address and port. */
        numeric_endpoint = *numeric;
        numeric_address.ai_addr = (struct sockaddr *)&numeric_endpoint;
        numeric_address.ai_addrlen = address_length(&numeric_endpoint);
        addresses = &numeric_address;
    } else if (resolve_target(host, port, &hints, &addresses, deadline_ms,
                              client, RESOLVE_TCP) != 0) {
        *status = 4; /* Host unreachable. */
        return INVALID_FD;
    }

    *status = 1; /* General failure. */
    /* Stagger candidates within one budget, bounding sockets for small devices. */
    uint64_t next_start_ms = monotonic_milliseconds();
    struct addrinfo *cursors[2] = {addresses, addresses};
    int family_index = 0;
    struct addrinfo *first = next_connect_address(&cursors[0], AF_INET);
    struct addrinfo *first_ipv6 = next_connect_address(&cursors[1], AF_INET6);
    /* Keep the first usable resolver result as the preferred family. */
    for (struct addrinfo *address = addresses; address; address = address->ai_next) {
        if (address == first || address == first_ipv6) {
            family_index = address == first_ipv6;
            break;
        }
    }
    cursors[0] = first;
    cursors[1] = first_ipv6;
    pollfd_t pending[CONNECT_PENDING_LIMIT];
    unsigned int count = 0;
    while (cursors[0] || cursors[1] || count) {
        if (!remaining_milliseconds(deadline_ms) || !tcp_socket_open(client)) {
            *status = 4;
            break;
        }
        if (count < CONNECT_PENDING_LIMIT && (cursors[0] || cursors[1]) &&
            (!count || monotonic_milliseconds() >= next_start_ms)) {
            struct addrinfo *address = next_connect_address(&cursors[family_index],
                                                            family_index ? AF_INET6 : AF_INET);
            if (!address) {
                family_index = 1 - family_index;
                address = next_connect_address(&cursors[family_index],
                                                family_index ? AF_INET6 : AF_INET);
            }
            if (!address) continue;
            family_index = 1 - family_index;
            struct sockaddr_storage endpoint = {0};
            memcpy(&endpoint, address->ai_addr, address->ai_addrlen);
            normalize_ipv4_mapped(&endpoint);
            socket_t fd = socket(endpoint.ss_family, SOCK_STREAM, IPPROTO_TCP);
            if (fd == INVALID_FD) {
                *status = connect_error_status(socket_error());
                next_start_ms = monotonic_milliseconds();
                continue;
            }
            if (!set_nonblocking(fd, 1)) {
                *status = connect_error_status(socket_error());
                close_socket(fd);
                next_start_ms = monotonic_milliseconds();
                continue;
            }
            if (connect(fd, (struct sockaddr *)&endpoint, address_length(&endpoint)) == 0) {
                result = fd;
                break;
            }
            int error = socket_error();
#ifdef _WIN32
            int in_progress = error == WSAEWOULDBLOCK || error == WSAEINPROGRESS;
#else
            int in_progress = error == EINPROGRESS || error == EINTR;
#endif
            if (in_progress) {
                pending[count++] = (pollfd_t){fd, POLLOUT, 0};
                next_start_ms = monotonic_milliseconds() + CONNECT_FALLBACK_DELAY_MS;
            } else {
                *status = connect_error_status(error);
                close_socket(fd);
                next_start_ms = monotonic_milliseconds();
            }
            continue;
        }
        if (!count) continue;
        int timeout_ms = remaining_milliseconds(deadline_ms);
        if (count < CONNECT_PENDING_LIMIT && (cursors[0] || cursors[1])) {
            int delay_ms = remaining_milliseconds(next_start_ms);
            if (delay_ms < timeout_ms) timeout_ms = delay_ms;
        }
        if (client != INVALID_FD && timeout_ms > TCP_PEER_CHECK_INTERVAL_MS)
            timeout_ms = TCP_PEER_CHECK_INTERVAL_MS;
        int ready = wait_for_connect(pending, count, timeout_ms);
        if (ready < 0) {
            int error = socket_error();
            if (interrupted(error)) continue;
            *status = connect_error_status(error);
            break;
        }
        if (!remaining_milliseconds(deadline_ms)) {
            *status = 4;
            break;
        }
        if (ready > 0 && !tcp_socket_open(client)) {
            *status = 4;
            break;
        }
        for (unsigned int i = 0; i < count && ready > 0;) {
            if (!pending[i].revents) {
                ++i;
                continue;
            }
            int error = 0;
            socklen_t error_length = (socklen_t)sizeof(error);
            if (getsockopt(pending[i].fd, SOL_SOCKET, SO_ERROR, (char *)&error,
                           &error_length) != 0) error = socket_error();
            if (!error && !(pending[i].revents & POLLNVAL)) {
                result = pending[i].fd;
                pending[i] = pending[--count];
                goto connected;
            }
            *status = connect_error_status(error);
            close_socket(pending[i].fd);
            pending[i] = pending[--count];
            next_start_ms = monotonic_milliseconds();
        }
    }
connected:
    for (unsigned int i = 0; i < count; ++i) close_socket(pending[i].fd);
    if (!remaining_milliseconds(deadline_ms) ||
        (result != INVALID_FD && !tcp_socket_open(client))) {
        if (result != INVALID_FD) close_socket(result);
        result = INVALID_FD;
        *status = 4;
    }
    if (result != INVALID_FD) *status = 0;
    if (!numeric) freeaddrinfo(addresses);
    return result;
}

struct relay_direction {
    size_t offset, length;
    int read_open, write_shutdown;
};

static int refresh_idle_deadline(uint64_t *deadline_ms) {
    uint64_t now = monotonic_milliseconds();
    if (now >= *deadline_ms) return 0;
    *deadline_ms = now + IDLE_TIMEOUT_SECONDS * 1000;
    return 1;
}

static void relay(socket_t client, socket_t target) {
    socket_t sockets[2] = {client, target};
    /* Only bytes committed by recv enter the ring. Leave unused pages untouched. */
    unsigned char data[2][16384];
    const size_t capacity = sizeof(data[0]);
    struct relay_direction buffers[2] = {
        {.read_open = 1}, {.read_open = 1}
    };
    uint64_t deadline_ms = monotonic_milliseconds() + IDLE_TIMEOUT_SECONDS * 1000;
    for (;;) {
        pollfd_t fds[2];
        int indices[2];
        unsigned int count = 0;
        unsigned int paused_peers = 0;
        for (int i = 0; i < 2; ++i) {
            struct relay_direction *buffer = &buffers[i];
            if (!buffer->read_open && !buffer->length && !buffer->write_shutdown) {
#ifdef _WIN32
                shutdown(sockets[1 - i], SD_SEND);
#else
                shutdown(sockets[1 - i], SHUT_WR);
#endif
                buffer->write_shutdown = 1;
            }
            short events = 0;
            if (buffer->read_open && buffer->length < capacity) events |= POLLIN;
            if (buffers[1 - i].length) events |= POLLOUT;
            if (events) {
                indices[count] = i;
                fds[count++] = (pollfd_t){sockets[i], events, 0};
            } else if (buffer->length) {
                /* Backpressure removes this peer from poll, but its reset must
                   still release the session without waiting for idle timeout. */
                paused_peers |= 1u << i;
            }
        }
        int timeout_ms = remaining_milliseconds(deadline_ms);
        if (!count || !timeout_ms) return;
        if (paused_peers && timeout_ms > TCP_PEER_CHECK_INTERVAL_MS)
            timeout_ms = TCP_PEER_CHECK_INTERVAL_MS;
        int ready = poll_sockets(fds, count, timeout_ms);
        if (ready < 0 && interrupted(socket_error())) continue;
        if (ready < 0) return;
        /* A ready event cannot revive a session after a delayed wakeup. */
        if (!remaining_milliseconds(deadline_ms)) return;
        for (int i = 0; i < 2; ++i)
            if ((paused_peers & (1u << i)) && !tcp_socket_open(sockets[i])) return;
        if (!ready) continue; /* Periodic checks do not refresh the idle deadline. */

        short events[2] = {0};
        for (unsigned int j = 0; j < count; ++j) {
            if (fds[j].revents & POLLNVAL) return;
            events[indices[j]] = fds[j].revents;
        }
        for (int i = 0; i < 2; ++i) {
            struct relay_direction *buffer = &buffers[i];
            int was_empty = !buffer->length;
            if (buffer->read_open && buffer->length < capacity &&
                (events[i] & (POLLIN | POLLERR | POLLHUP))) {
                if (!remaining_milliseconds(deadline_ms)) return;
                /* A ring keeps unsent bytes in place under backpressure. */
                size_t tail = (buffer->offset + buffer->length) % capacity;
                size_t contiguous = capacity - tail;
                if (contiguous > capacity - buffer->length)
                    contiguous = capacity - buffer->length;
                int n = recv(sockets[i], (char *)data[i] + tail, (int)contiguous, 0);
                if (n > 0) {
                    if (!refresh_idle_deadline(&deadline_ms)) return;
                    buffer->length += (size_t)n;
                } else if (n == 0) {
                    buffer->read_open = 0;
                } else {
                    int error = socket_error();
                    if (!interrupted(error) && !would_block(error)) return;
                }
            }
            /* Try new data once immediately. A backlog waits for its writer. */
            if (buffer->length && (was_empty || (events[1 - i] & (POLLOUT | POLLERR | POLLHUP)))) {
                if (!remaining_milliseconds(deadline_ms)) return;
                size_t contiguous = capacity - buffer->offset;
                if (contiguous > buffer->length) contiguous = buffer->length;
                int n = send(sockets[1 - i], (const char *)data[i] + buffer->offset,
                             (int)contiguous, 0);
                if (n > 0) {
                    if (!refresh_idle_deadline(&deadline_ms)) return;
                    buffer->offset = (buffer->offset + (size_t)n) % capacity;
                    buffer->length -= (size_t)n;
                    if (!buffer->length) buffer->offset = 0;
                } else {
                    int error = socket_error();
                    if (!n || (!interrupted(error) && !would_block(error))) return;
                }
            }
        }
    }
}

static void normalize_ipv4_mapped(struct sockaddr_storage *address) {
    static const unsigned char prefix[12] =
        {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255};
    if (address->ss_family == AF_INET6) {
        const struct sockaddr_in6 *ipv6 = (const struct sockaddr_in6 *)address;
        if (memcmp(&ipv6->sin6_addr, prefix, sizeof(prefix)) == 0) {
            struct sockaddr_in ipv4;
            memset(&ipv4, 0, sizeof(ipv4));
            ipv4.sin_family = AF_INET;
            ipv4.sin_port = ipv6->sin6_port;
            memcpy(&ipv4.sin_addr, (const unsigned char *)&ipv6->sin6_addr + 12, 4);
            memset(address, 0, sizeof(*address));
            memcpy(address, &ipv4, sizeof(ipv4));
        }
    }
}

static int canonical_ipv4_text(const char *host) {
    const char *p = host;
    for (unsigned int part = 0; part < 4; ++part) {
        if (*p < '0' || *p > '9') return 0;
        if (*p == '0' && p[1] >= '0' && p[1] <= '9') return 0;
        unsigned int value = 0;
        do {
            value = value * 10 + (unsigned int)(*p++ - '0');
            if (value > 255) return 0;
        } while (*p >= '0' && *p <= '9');
        if (part == 3) return *p == '\0';
        if (*p != '.') return 0;
        ++p;
    }
    return 0;
}

/* Convert standard IP literals without changing the system's legacy/scoped parsing. */
static int parse_numeric_host(const char *host, struct sockaddr_storage *address) {
    const char *last_colon = strrchr(host, ':');
    if (last_colon) {
        for (const char *p = host; *p; ++p)
            if (*p != ':' && *p != '.' && !(*p >= '0' && *p <= '9') &&
                !(*p >= 'a' && *p <= 'f') && !(*p >= 'A' && *p <= 'F')) return 0;
        if (strchr(host, '.') && !canonical_ipv4_text(last_colon + 1)) return 0;
    } else if (!canonical_ipv4_text(host)) {
        return 0;
    }
    struct sockaddr_in ipv4 = {0};
    struct sockaddr_in6 ipv6 = {0};
    if (!last_colon && inet_pton(AF_INET, host, &ipv4.sin_addr) == 1) {
        ipv4.sin_family = AF_INET;
        memset(address, 0, sizeof(*address));
        memcpy(address, &ipv4, sizeof(ipv4));
        return 1;
    }
    if (last_colon && inet_pton(AF_INET6, host, &ipv6.sin6_addr) == 1) {
        ipv6.sin6_family = AF_INET6;
        memset(address, 0, sizeof(*address));
        memcpy(address, &ipv6, sizeof(ipv6));
        return 1;
    }
    return 0;
}

static socklen_t address_length(const struct sockaddr_storage *address) {
    return (socklen_t)(address->ss_family == AF_INET ? sizeof(struct sockaddr_in) :
                       sizeof(struct sockaddr_in6));
}

static int same_ip(const struct sockaddr_storage *a,
                   const struct sockaddr_storage *b) {
    if (a->ss_family != b->ss_family) return 0;
    if (a->ss_family == AF_INET) {
        return ((const struct sockaddr_in *)a)->sin_addr.s_addr ==
               ((const struct sockaddr_in *)b)->sin_addr.s_addr;
    }
    if (a->ss_family == AF_INET6) {
        const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)b;
        return memcmp(&x->sin6_addr, &y->sin6_addr, 16) == 0 &&
               x->sin6_scope_id == y->sin6_scope_id;
    }
    return 0;
}

static unsigned short address_port(const struct sockaddr_storage *address) {
    if (address->ss_family == AF_INET)
        return ntohs(((const struct sockaddr_in *)address)->sin_port);
    return ntohs(((const struct sockaddr_in6 *)address)->sin6_port);
}

static void set_address_port(struct sockaddr_storage *address, unsigned short port) {
    if (address->ss_family == AF_INET)
        ((struct sockaddr_in *)address)->sin_port = htons(port);
    else
        ((struct sockaddr_in6 *)address)->sin6_port = htons(port);
}

struct udp_destination {
    uint64_t expires_at_ms;
    unsigned char address[16];
    uint32_t scope_id;
    uint16_t family, port;
};

struct udp_dns_entry {
    char host[256];
    struct sockaddr_storage address;
    uint64_t expires_at_ms;
};

/* Send and receive paths normalize IPv4-mapped addresses before lookup. */
static int matches_udp_destination(const struct udp_destination *destination,
                                   const struct sockaddr_storage *address, unsigned short port) {
    if (destination->port != port || destination->family != address->ss_family) return 0;
    if (destination->family == AF_INET) {
        const struct sockaddr_in *ipv4 = (const struct sockaddr_in *)address;
        return memcmp(destination->address, &ipv4->sin_addr, sizeof(ipv4->sin_addr)) == 0;
    }
    const struct sockaddr_in6 *ipv6 = (const struct sockaddr_in6 *)address;
    return destination->scope_id == ipv6->sin6_scope_id &&
           memcmp(destination->address, &ipv6->sin6_addr, sizeof(ipv6->sin6_addr)) == 0;
}

static void remember_udp_destination(struct udp_destination *destinations,
                                     const struct sockaddr_storage *address, uint64_t now) {
    unsigned short port = address_port(address);
    uint64_t expiry = now + UDP_DESTINATION_TTL_SECONDS * 1000;
    unsigned int slot = 0;
    for (unsigned int i = 0; i < UDP_DESTINATION_LIMIT; ++i) {
        if (destinations[i].expires_at_ms > now &&
            matches_udp_destination(&destinations[i], address, port)) {
            destinations[i].expires_at_ms = expiry;
            return;
        }
        if (destinations[i].expires_at_ms < destinations[slot].expires_at_ms) slot = i;
    }
    struct udp_destination *destination = &destinations[slot];
    destination->family = address->ss_family;
    destination->port = port;
    if (destination->family == AF_INET) {
        const struct sockaddr_in *ipv4 = (const struct sockaddr_in *)address;
        memcpy(destination->address, &ipv4->sin_addr, sizeof(ipv4->sin_addr));
    } else {
        const struct sockaddr_in6 *ipv6 = (const struct sockaddr_in6 *)address;
        memcpy(destination->address, &ipv6->sin6_addr, sizeof(ipv6->sin6_addr));
        destination->scope_id = ipv6->sin6_scope_id;
    }
    destination->expires_at_ms = expiry;
}

static int known_udp_destination(const struct udp_destination *destinations,
                                 const struct sockaddr_storage *source) {
    if (source->ss_family != AF_INET && source->ss_family != AF_INET6) return 0;
    uint64_t now = monotonic_milliseconds();
    unsigned short port = address_port(source);
    for (unsigned int i = 0; i < UDP_DESTINATION_LIMIT; ++i) {
        if (destinations[i].expires_at_ms > now &&
            matches_udp_destination(&destinations[i], source, port))
            return 1;
    }
    return 0;
}

static int send_udp_request(const unsigned char *payload, size_t length,
                            struct sockaddr_storage *destination,
                            socket_t *ipv4, socket_t *ipv6,
                            struct udp_destination *destinations, uint64_t deadline_ms) {
    if (!remaining_milliseconds(deadline_ms)) return 0;
    /* Winsock IPv6 sockets may reject mapped IPv4 destinations by default. */
    normalize_ipv4_mapped(destination);
    socket_t *outbound = destination->ss_family == AF_INET ? ipv4 : ipv6;
    if (*outbound == INVALID_FD) {
        *outbound = socket(destination->ss_family, SOCK_DGRAM, IPPROTO_UDP);
        if (*outbound != INVALID_FD &&
            (!set_udp_socket_options(*outbound) || !set_nonblocking(*outbound, 1))) {
            close_socket(*outbound);
            *outbound = INVALID_FD;
        }
    }
    socklen_t destination_length = address_length(destination);
    if (*outbound == INVALID_FD || !remaining_milliseconds(deadline_ms) ||
        sendto(*outbound, (const char *)payload, (int)length, 0,
               (const struct sockaddr *)destination, destination_length) != (int)length)
        return 0;
    uint64_t sent_at_ms = monotonic_milliseconds();
    if (sent_at_ms >= deadline_ms) return 0;
    remember_udp_destination(destinations, destination, sent_at_ms);
    return 1;
}

static int udp_dns_host_equal(const char *cached, const char *host) {
    if (!strcmp(cached, host)) return 1;
    /* RFC 4343 folds ASCII letters in DNS names. Restrict sharing to ordinary
       DNS spelling: resolver-specific strings (e.g. IPv6 interface scopes)
       and non-ASCII input retain their original, exact cache identity. */
    while (*host) {
        unsigned char a = (unsigned char)*cached++;
        unsigned char b = (unsigned char)*host++;
        if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + ('a' - 'A'));
        if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + ('a' - 'A'));
        if (a != b || !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
                        b == '-' || b == '_' || b == '.')) return 0;
    }
    return *cached == '\0'; /* Keep relative names distinct from names ending in a dot. */
}

static int forward_udp_request(const unsigned char *packet, size_t length,
                                socket_t *ipv4, socket_t *ipv6,
                                struct udp_destination *destinations,
                                struct udp_dns_entry *dns_cache, uint64_t deadline_ms,
                                socket_t udp_control) {
    char host[256], port[6];
    struct sockaddr_storage destination;
    memset(&destination, 0, sizeof(destination));
    size_t offset = 4, address_size;
    if (!remaining_milliseconds(deadline_ms) ||
        length < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0)
        return 0; /* Fragmented UDP datagrams are not supported. */
    if (packet[3] == 1 || packet[3] == 4) {
        int family = packet[3] == 1 ? AF_INET : AF_INET6;
        address_size = family == AF_INET ? 4 : 16;
        if (length < offset + address_size + 2) return 0;
        destination.ss_family = (unsigned short)family;
        if (family == AF_INET)
            memcpy(&((struct sockaddr_in *)&destination)->sin_addr, packet + offset, 4);
        else
            memcpy(&((struct sockaddr_in6 *)&destination)->sin6_addr, packet + offset, 16);
        offset += address_size;
    } else if (packet[3] == 3) {
        if (length < offset + 1 || packet[offset] == 0) return 0;
        address_size = packet[offset++];
        if (length < offset + address_size + 2 ||
            memchr(packet + offset, '\0', address_size) != NULL) return 0;
        memcpy(host, packet + offset, address_size);
        host[address_size] = '\0';
        offset += address_size;
    } else {
        return 0;
    }
    unsigned short target_port = (unsigned short)(packet[offset] << 8 | packet[offset + 1]);
    offset += 2;
    if (packet[3] != 3 || parse_numeric_host(host, &destination)) {
        /* Numeric addresses already contain everything needed by sendto. */
        set_address_port(&destination, target_port);
        return send_udp_request(packet + offset, length - offset, &destination,
                                ipv4, ipv6, destinations, deadline_ms);
    }
    snprintf(port, sizeof(port), "%u", (unsigned)target_port);

    uint64_t now = monotonic_milliseconds();
    unsigned int slot = 0;
    for (unsigned int i = 0; i < UDP_DNS_CACHE_LIMIT; ++i) {
        if (dns_cache[i].expires_at_ms > now && udp_dns_host_equal(dns_cache[i].host, host)) {
            destination = dns_cache[i].address;
            set_address_port(&destination, target_port);
            if (send_udp_request(packet + offset, length - offset, &destination,
                                 ipv4, ipv6, destinations, deadline_ms)) return 1;
            /* Retry resolution and other candidates after a cached send fails. */
            dns_cache[i].expires_at_ms = 0;
        }
        if (dns_cache[i].expires_at_ms < dns_cache[slot].expires_at_ms) slot = i;
    }

    struct addrinfo hints, *addresses = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    hints.ai_flags = AI_NUMERICSERV;
    uint64_t dns_deadline_ms = monotonic_milliseconds() + CONNECT_TIMEOUT_SECONDS * 1000;
    if (deadline_ms < dns_deadline_ms) dns_deadline_ms = deadline_ms;
    int error = resolve_target(host, port, &hints, &addresses, dns_deadline_ms,
                               udp_control, RESOLVE_UDP);
    if (!udp_control_open(udp_control, deadline_ms)) {
        if (addresses) freeaddrinfo(addresses);
        return -1; /* End the association before processing queued UDP replies. */
    }
    if (error) return 0;
    int forwarded = 0;
    for (struct addrinfo *address = addresses; address; address = address->ai_next) {
        if (!remaining_milliseconds(deadline_ms)) break;
        if (address->ai_family != AF_INET && address->ai_family != AF_INET6) continue;
        if ((size_t)address->ai_addrlen > sizeof(destination)) continue;
        memset(&destination, 0, sizeof(destination));
        memcpy(&destination, address->ai_addr, address->ai_addrlen);
        if (send_udp_request(packet + offset, length - offset, &destination,
                             ipv4, ipv6, destinations, deadline_ms)) {
            strcpy(dns_cache[slot].host, host);
            dns_cache[slot].address = destination;
            dns_cache[slot].expires_at_ms = monotonic_milliseconds() +
                                          UDP_DNS_CACHE_TTL_SECONDS * 1000;
            forwarded = 1;
            break;
        }
    }
    freeaddrinfo(addresses);
    return forwarded;
}

static int forward_udp_reply(socket_t outbound, socket_t association,
                              const struct sockaddr_storage *client_address,
                              unsigned char *packet,
                              const struct udp_destination *destinations, uint64_t deadline_ms) {
    if (!remaining_milliseconds(deadline_ms)) return 0;
    struct sockaddr_storage source;
    socklen_t source_length = (socklen_t)sizeof(source);
    int count = recvfrom(outbound, (char *)packet + 22, UDP_BUFFER_SIZE - 22, 0,
                         (struct sockaddr *)&source, &source_length);
    if (count < 0 || !remaining_milliseconds(deadline_ms)) return 0;
    normalize_ipv4_mapped(&source);
    if (!known_udp_destination(destinations, &source)) return 0;
    size_t header_length;
    unsigned char *reply;
    if (source.ss_family == AF_INET) {
        const struct sockaddr_in *ipv4 = (const struct sockaddr_in *)&source;
        header_length = 10;
        reply = packet + 12;
        reply[3] = 1;
        memcpy(reply + 4, &ipv4->sin_addr, 4);
        memcpy(reply + 8, &ipv4->sin_port, 2);
    } else if (source.ss_family == AF_INET6) {
        const struct sockaddr_in6 *ipv6 = (const struct sockaddr_in6 *)&source;
        header_length = 22;
        reply = packet;
        reply[3] = 4;
        memcpy(reply + 4, &ipv6->sin6_addr, 16);
        memcpy(reply + 20, &ipv6->sin6_port, 2);
    } else {
        return 0;
    }
    reply[0] = 0;
    reply[1] = 0;
    reply[2] = 0;
    int reply_length = count + (int)header_length;
    return remaining_milliseconds(deadline_ms) &&
           sendto(association, (const char *)reply, reply_length, 0,
                  (const struct sockaddr *)client_address,
                  address_length(client_address)) == reply_length &&
           remaining_milliseconds(deadline_ms);
}

static void udp_associate(socket_t client, unsigned short requested_port) {
    struct sockaddr_storage local, peer, udp_client;
    struct udp_destination destinations[UDP_DESTINATION_LIMIT] = {0};
    struct udp_dns_entry dns_cache[UDP_DNS_CACHE_LIMIT] = {0};
    socklen_t length = (socklen_t)sizeof(local);
    socket_t association = INVALID_FD, ipv4 = INVALID_FD, ipv6 = INVALID_FD;
    if (getsockname(client, (struct sockaddr *)&local, &length) != 0) goto failed;
    length = (socklen_t)sizeof(peer);
    if (getpeername(client, (struct sockaddr *)&peer, &length) != 0) goto failed;
    normalize_ipv4_mapped(&local);
    normalize_ipv4_mapped(&peer);
    if (local.ss_family != AF_INET && local.ss_family != AF_INET6) goto failed;
    set_address_port(&local, 0);
    association = socket(local.ss_family, SOCK_DGRAM, IPPROTO_UDP);
    if (association == INVALID_FD ||
        !set_udp_socket_options(association) ||
        bind(association, (struct sockaddr *)&local, address_length(&local)) != 0 ||
        !set_nonblocking(association, 1))
        goto failed;
    if (!send_reply(client, 0, association)) goto done;

    unsigned char packet[UDP_BUFFER_SIZE];
    int client_known = 0;
    uint64_t deadline_ms = monotonic_milliseconds() + IDLE_TIMEOUT_SECONDS * 1000;
    for (;;) {
        pollfd_t readable[4] = {
            {client, POLLIN, 0},
            {association, POLLIN, 0}
        };
        unsigned int count = 2;
        int ipv4_index = -1, ipv6_index = -1;
        if (ipv4 != INVALID_FD) {
            ipv4_index = (int)count;
            readable[count++] = (pollfd_t){ipv4, POLLIN, 0};
        }
        if (ipv6 != INVALID_FD) {
            ipv6_index = (int)count;
            readable[count++] = (pollfd_t){ipv6, POLLIN, 0};
        }
        int timeout_ms = remaining_milliseconds(deadline_ms);
        if (!timeout_ms) break;
        int ready = poll_sockets(readable, count, timeout_ms);
        if (ready < 0) {
            if (interrupted(socket_error())) continue;
            break;
        }
        if (ready == 0 || !remaining_milliseconds(deadline_ms)) break;
        if (readable[0].revents) {
            /* The TCP control connection defines the association lifetime. */
            if (!udp_control_open_buffered(client, deadline_ms, (char *)packet,
                                           sizeof(packet))) break;
        }
        if (readable[1].revents) {
            struct sockaddr_storage source;
            socklen_t source_length = (socklen_t)sizeof(source);
            int count = recvfrom(association, (char *)packet, sizeof(packet), 0,
                                 (struct sockaddr *)&source, &source_length);
            if (count >= 0) {
                normalize_ipv4_mapped(&source);
                if (same_ip(&peer, &source) &&
                    (!requested_port || address_port(&source) == requested_port) &&
                    (!client_known || address_port(&source) == address_port(&udp_client))) {
                    int forwarded = forward_udp_request(packet, (size_t)count, &ipv4, &ipv6,
                                                          destinations, dns_cache,
                                                          deadline_ms, client);
                    if (forwarded < 0) break;
                    if (forwarded) {
                        if (!refresh_idle_deadline(&deadline_ms)) break;
                        udp_client = source;
                        client_known = 1;
                    }
                }
            }
        }
        if (client_known && ipv4_index >= 0 && readable[ipv4_index].revents)
            if (forward_udp_reply(ipv4, association, &udp_client, packet, destinations, deadline_ms) &&
                !refresh_idle_deadline(&deadline_ms)) break;
        if (client_known && ipv6_index >= 0 && readable[ipv6_index].revents)
            if (forward_udp_reply(ipv6, association, &udp_client, packet, destinations, deadline_ms) &&
                !refresh_idle_deadline(&deadline_ms)) break;
    }
    goto done;
failed:
    send_reply(client, 1, INVALID_FD);
done:
    if (association != INVALID_FD) close_socket(association);
    if (ipv4 != INVALID_FD) close_socket(ipv4);
    if (ipv6 != INVALID_FD) close_socket(ipv6);
}

static void handle_client(socket_t client) {
    unsigned char header[4], methods[255], port_bytes[2];
    char host[256], port[6];
    struct sockaddr_storage address;
    memset(&address, 0, sizeof(address));
    socket_t target = INVALID_FD;
    uint64_t deadline_ms = monotonic_milliseconds() + HANDSHAKE_TIMEOUT_SECONDS * 1000;
    if (!set_nonblocking(client, 1)) goto done;

    if (!recv_all(client, header, 2, deadline_ms) || header[0] != 5 || header[1] == 0) goto done;
    if (!recv_all(client, methods, header[1], deadline_ms)) goto done;
    int no_auth = 0;
    for (unsigned int i = 0; i < header[1]; ++i) {
        if (methods[i] == 0) no_auth = 1;
    }
    unsigned char selection[2] = {5, no_auth ? 0 : 255};
    if (!send_all(client, selection, sizeof(selection), deadline_ms) || !no_auth) goto done;

    if (!recv_all(client, header, 4, deadline_ms) || header[0] != 5 || header[2] != 0) goto done;
    if (header[1] != 1 && header[1] != 3) {
        send_reply(client, 7, INVALID_FD); /* Command not supported. */
        goto done;
    }
    if (header[3] == 1 || header[3] == 4) {
        int family = header[3] == 1 ? AF_INET : AF_INET6;
        address.ss_family = (unsigned short)family;
        size_t length = family == AF_INET ? 4 : 16;
        unsigned char *bytes = family == AF_INET ?
            (unsigned char *)&((struct sockaddr_in *)&address)->sin_addr :
            (unsigned char *)&((struct sockaddr_in6 *)&address)->sin6_addr;
        if (!recv_all(client, bytes, length, deadline_ms)) goto done;
    } else if (header[3] == 3) {
        unsigned char length;
        if (!recv_all(client, &length, 1, deadline_ms) || length == 0) goto done;
        if (!recv_all(client, (unsigned char *)host, length, deadline_ms)) goto done;
        if (memchr(host, '\0', length) != NULL) goto done;
        host[length] = '\0';
        parse_numeric_host(host, &address);
    } else {
        send_reply(client, 8, INVALID_FD); /* Address type not supported. */
        goto done;
    }
    if (!recv_all(client, port_bytes, 2, deadline_ms)) goto done;
    unsigned short target_port = (unsigned short)(port_bytes[0] << 8 | port_bytes[1]);

    if (header[1] == 3) {
        udp_associate(client, target_port);
        goto done;
    }

    unsigned char status;
    if (header[3] == 3 && address.ss_family == AF_UNSPEC) {
        snprintf(port, sizeof(port), "%u", (unsigned)target_port);
        target = connect_target(host, port, NULL, &status, client);
    } else {
        set_address_port(&address, target_port);
        target = connect_target(NULL, NULL, &address, &status, client);
    }
    if (!send_reply(client, status, target)) goto done;
    if (target == INVALID_FD) goto done;
    relay(client, target);

done:
    if (target != INVALID_FD) close_socket(target);
    close_socket(client);
}

#ifdef _WIN32
static DWORD WINAPI client_thread(LPVOID argument) {
    socket_t client = *(socket_t *)argument;
    free(argument);
    handle_client(client);
    atomic_fetch_sub_explicit(&active_clients, 1, memory_order_relaxed);
    return 0;
}
#else
static void *client_thread(void *argument) {
    socket_t client = *(socket_t *)argument;
    free(argument);
    handle_client(client);
    atomic_fetch_sub_explicit(&active_clients, 1, memory_order_relaxed);
    return NULL;
}
#endif

static int valid_listen_port(const char *text) {
    if (!*text) return 0;
    unsigned int value = 0;
    for (; *text; ++text) {
        if (*text < '0' || *text > '9') return 0;
        value = value * 10 + (unsigned int)(*text - '0');
        if (value > 65535) return 0;
    }
    return 1;
}

static void print_usage(FILE *stream, const char *program) {
    fprintf(stream, "Usage: %s [listen-address [port]]\n"
                    "Default: 0.0.0.0:1080; port 0 selects an available port.\n", program);
}

int main(int argc, char **argv) {
    const char *host = argc > 1 ? argv[1] : "0.0.0.0";
    const char *port = argc > 2 ? argv[2] : "1080";
    if (argc == 2 && (!strcmp(argv[1], "--help") || !strcmp(argv[1], "-h"))) {
        print_usage(stdout, argv[0]);
        return 0;
    }
    if (argc > 3) {
        print_usage(stderr, argv[0]);
        return 1;
    }
    if (!valid_listen_port(port)) {
        fprintf(stderr, "Invalid port: expected a decimal number from 0 to 65535\n");
        return 1;
    }
    if (!*host) {
        fprintf(stderr, "Invalid listen address\n");
        return 1;
    }
#ifdef _WIN32
    WSADATA winsock;
    if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
#else
    signal(SIGPIPE, SIG_IGN);
#endif

    socket_t listener = INVALID_FD;
    struct addrinfo hints;
    struct addrinfo *addresses = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_PASSIVE | AI_NUMERICSERV;
    if (getaddrinfo(host, port, &hints, &addresses) != 0) {
        fprintf(stderr, "Invalid listen address or port\n");
        goto done;
    }
    for (struct addrinfo *address = addresses; address; address = address->ai_next) {
        socket_t fd = socket(address->ai_family, address->ai_socktype, address->ai_protocol);
        if (fd == INVALID_FD) continue;
#ifdef _WIN32
        /* A wildcard listener must not be shadowed by another local bind. */
        if (!set_exclusive_address_use(fd)) {
            close_socket(fd);
            continue;
        }
#else
        int reuse = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#endif
        if (bind(fd, address->ai_addr, (socklen_t)address->ai_addrlen) == 0 &&
            listen(fd, SOMAXCONN) == 0) {
            listener = fd;
            break;
        }
        close_socket(fd);
    }
    freeaddrinfo(addresses);
    if (listener == INVALID_FD) {
        fprintf(stderr, "Could not listen on %s:%s\n", host, port);
        goto done;
    }
    struct sockaddr_storage bound;
    socklen_t bound_length = (socklen_t)sizeof(bound);
    char bound_host[256] = {0};
    if (getsockname(listener, (struct sockaddr *)&bound, &bound_length) != 0 ||
        getnameinfo((struct sockaddr *)&bound, bound_length,
                    bound_host, sizeof(bound_host), NULL, 0, NI_NUMERICHOST) != 0) {
        fprintf(stderr, "Could not determine listen endpoint\n");
        goto done;
    }
    int ipv6 = bound.ss_family == AF_INET6;
    fprintf(stderr, "SOCKS5 listening on %s%s%s:%u\n",
            ipv6 ? "[" : "", bound_host, ipv6 ? "]" : "", (unsigned)address_port(&bound));

    for (;;) {
        socket_t client = accept(listener, NULL, NULL);
        if (client == INVALID_FD) {
            int error = socket_error();
            int delay = accept_retry_delay(error);
            if (delay >= 0) {
                retry_pause(delay);
                continue;
            }
            fprintf(stderr, "accept failed: %d\n", error);
            break;
        }
        if (!reserve_client()) {
            close_socket(client);
            continue;
        }
        socket_t *argument = malloc(sizeof(*argument));
        if (!argument) {
            close_socket(client);
            atomic_fetch_sub_explicit(&active_clients, 1, memory_order_relaxed);
            retry_pause(100);
            continue;
        }
        *argument = client;
#ifdef _WIN32
        HANDLE thread = CreateThread(NULL, 0, client_thread, argument, 0, NULL);
        if (thread) CloseHandle(thread);
        else {
            free(argument);
            close_socket(client);
            atomic_fetch_sub_explicit(&active_clients, 1, memory_order_relaxed);
            retry_pause(100);
        }
#else
        pthread_t thread;
        if (pthread_create(&thread, NULL, client_thread, argument) == 0) {
            pthread_detach(thread);
        } else {
            free(argument);
            close_socket(client);
            atomic_fetch_sub_explicit(&active_clients, 1, memory_order_relaxed);
            retry_pause(100);
        }
#endif
    }
done:
    if (listener != INVALID_FD) close_socket(listener);
#ifdef _WIN32
    WSACleanup();
#endif
    return 1;
}
