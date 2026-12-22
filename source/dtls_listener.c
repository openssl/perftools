/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * Perf test for the DTLS listener: SSL_new_listener() on a DTLS method,
 * SSL_accept_connection() and the connections it hands out. Public API only.
 *
 * What is measured, and why
 *
 * A DTLS server has one UDP socket for all its peers. The listener owns it
 * and matches every datagram to a connection by its source address. For a
 * ClientHello from an address it does not know it starts a pending
 * connection, which it keeps until the handshake is complete. A source
 * address is easy to forge, so anyone can leave a server with pending
 * connections for peers that never answer: half-open peers. The listener
 * limits them and drops them after a timeout, but while they are there it has
 * to look after them, and all its connections share the socket and the
 * listener's lock with them.
 *
 * The test therefore times what a server does for honest clients, handshakes
 * and records, with and without half-open peers pending, and what the
 * half-open peers cost themselves: when they arrive, when they are refused,
 * when they time out and when a retransmission to them is due.
 *
 * How it is measured
 *
 * One in-memory datagram pair stands in for the network, so the figures are
 * the cost of the library without the kernel. The listener owns one end. The
 * test injects datagrams at the other end under any source address it likes
 * and hands whatever the listener sends to the client it is addressed to.
 * Half-open peers are made by replaying one captured ClientHello under many
 * source addresses. Clients are real DTLS clients, each on a BIO of its own,
 * so only the server side goes through the listener, and the clock runs only
 * in the server's calls.
 *
 * Modes, each with the question it answers. A "listener call" is a
 * non-blocking SSL_accept_connection() that has no connection to return.
 *
 *   pend    What does a datagram of a ClientHello flood cost? -p hellos from
 *           new peers fill the pending table. Timed: a listener call that
 *           takes in a hello while there is room; then, with the table full,
 *           a call with no datagram (what every call pays for the pending
 *           peers), a call that takes in the same hello again from a pending
 *           peer, and one that takes in a hello which is refused.
 *   expire  For how long is the listener busy when many pending connections
 *           time out at once, and whom does it hold up? -p half-open peers
 *           time out together. Timed: the one listener call that drops them
 *           all; the calls of a second thread, the probe, which needs the
 *           listener's lock meanwhile; and the listener calls right after.
 *   rtx     The same when the retransmission timers of -p half-open peers
 *           fall due together. A DTLS 1.3 listener retransmits its
 *           HelloRetryRequest after 1 s; a DTLS 1.2 HelloVerifyRequest is not
 *           retransmitted, so there nothing is due.
 *   hs      How much of the server's time does a handshake take, and does an
 *           honest client pay for half-open peers? -n full handshakes, -c of
 *           them in flight at a time, with -p half-open peers pending.
 *           Timed: SSL_accept_connection() and SSL_do_handshake() of the
 *           server's connections, and SSL_free() of them.
 *   est     What does it cost to receive a record when all connections get
 *           their datagrams from one socket? -n records to each of -c
 *           established connections, with -p half-open peers pending.
 *           Timed: SSL_read() of the server's connections.
 *   mt      Does the server get faster with more threads on one listener? As
 *           est, on several threads that own an equal share of the
 *           connections each. The records are made in advance, so the
 *           threads do nothing but hand them to the network and read them.
 *           Timed: all of it, as records per second of the time that passed.
 *
 * The README describes every field of the output.
 */

#if defined(__linux__) && !defined(_GNU_SOURCE)
# define _GNU_SOURCE /* sched_setaffinity() */
#endif

#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#ifndef _WIN32
# include <libgen.h>
# include <unistd.h>
# include <time.h>
# include <sys/socket.h>
#else
# include <windows.h>
# include "perflib/getopt.h"
# include "perflib/basename.h"
#endif /* _WIN32 */
#ifdef __linux__
# include <sched.h>
#endif
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include "perflib/perflib.h"

/*
 * An EC certificate keeps the signature small next to what the listener does
 * for a handshake. Both files are in the test/certs directory of OpenSSL.
 */
#define CERT_FILE "server-ecdsa-cert.pem"
#define KEY_FILE "server-ecdsa-key.pem"

/*
 * No hybrid key share: the ClientHello has to fit one datagram, as it is
 * replayed to make half-open peers.
 */
#define GROUPS "?X25519:P-256"

#define MTU 1400
#define DGRAM_MAX 2048
/* Datagrams taken from the network at a time */
#define BATCH 32
/* Datagrams a client can have waiting; what does not fit is lost */
#define CLIENT_QUEUE 16
/* Application data per record */
#define PAYLOAD 64
/* Untimed rounds before the timed ones, which also see off the handshake */
#define WARM_ROUNDS 4
/* Connections established at a time by est and mt */
#define WAVE 256
/* Rounds of a wave of handshakes before it counts as stuck */
#define WAVE_ROUNDS 200
#define NS_PER_SEC ((uint64_t)1000000000)
#define NS_PER_MS ((uint64_t)1000000)
/* No series of timed calls runs for longer than this */
#define SAMPLE_NS (NS_PER_SEC * 3 / 2)
/* The first retransmission of a DTLS 1.3 HelloRetryRequest */
#define RTX_FIRST_NS NS_PER_SEC

/*
 * A peer is the address 10.x.y.z, port 4000; its index is the 24 bits x.y.z.
 * Clients that complete handshakes take the indices from 0.
 */
#define PEER_NET 0x0a000000u
#define PEER_PORT 4000
#define IDX_OVERCAP 0x400000u /* peers refused by a full pending table */
#define IDX_STALE 0x800000u /* half-open peers */
#define IDX_CAPTURE 0xfffffeu /* the client whose ClientHello is replayed */
#define IDX_NONE 0xffffffffu
#define MAX_PEERS 0x100000u

typedef struct {
    size_t len;
    unsigned char d[1];
} DGRAM;

typedef struct {
    SSL *ssl;
    BIO_ADDR *addr;
    unsigned int idx;
    /* datagrams from the listener that the client has not read yet */
    DGRAM *q[CLIENT_QUEUE];
    int qhead, qlen;
    /* handshake complete */
    int done;
    /* has written a datagram since this was cleared */
    int sent;
    /* keep what the client writes, do not send it */
    int store;
    DGRAM **stored;
    size_t num_stored, max_stored;
} CLIENT;

typedef enum {
    MODE_PEND = 0,
    MODE_EXPIRE,
    MODE_RTX,
    MODE_HS,
    MODE_EST,
    MODE_MT,
    MODE_END
} bench_mode_t;

static const struct {
    const char *name;
    /* the options that mean something to the mode */
    const char *opts;
    size_t conns, pending, count;
    /* the field that -t prints unless -f names another, and all the fields */
    const char *field, *fields;
} modes[] = {
    [MODE_PEND]   = { "pend", "p", 0, 256, 0, "fill_us_per_hello",
                      "fill_us_per_hello idle_tick_us_med idle_tick_us_mean"
                      " rehello_us_med rehello_us_mean overcap_us_med"
                      " overcap_us_mean" },
    [MODE_EXPIRE] = { "expire", "p", 0, 256, 0, "tick_us",
                      "tick_us us_per_conn probe_max_wait_us probe_calls"
                      " probe_mean_us next_first_us next_med_us" },
    [MODE_RTX]    = { "rtx", "p", 0, 256, 0, "tick_us",
                      "fill_ms tick_us retransmits us_per_rtx"
                      " probe_max_wait_us probe_calls probe_mean_us"
                      " next_first_us next_med_us" },
    [MODE_HS]     = { "hs", "cpni", 16, 0, 1024, "server_us_per_hs",
                      "handshakes server_us_per_hs hs_per_sec free_us" },
    [MODE_EST]    = { "est", "cpnia", 256, 0, 200, "server_us_per_record",
                      "records miss server_us_per_record" },
    [MODE_MT]     = { "mt", "cpn", 1024, 0, 200, "krecords_per_sec",
                      "records krecords_per_sec" },
};

static const char *prog;
static int terse;
/* The one field that terse output prints */
static const char *field;
static int dtls13;

static SSL_CTX *sctx, *cctx;
static PERFLIB_CREDS creds;
static BIO_METHOD *client_meth;
/* The listener's end of the network and the test's end */
static BIO *srv, *net;
static BIO_ADDR *srv_addr;
static BIO_ADDR *net_locals[BATCH];
/* The peer of the connection that was accepted last */
static BIO_ADDR *accepted_peer;
static SSL *listener;
static DGRAM *hello;
/* Lock for the CRYPTO_atomic_ functions where they need one */
static CRYPTO_RWLOCK *atomic_lock;

/* Clients and the server's connections to them, by peer index */
static CLIENT **ctab;
static SSL **stab;
/* 0: no connection, 1: in handshake, 2: handshake complete */
static unsigned char *sstate;
static size_t tab_n;
/* Clients that have sent something the server has not looked at yet */
static unsigned int *marks;
static size_t num_marks;
static size_t srv_done;

/* Datagrams the listener has sent, whoever they were for */
static size_t drained;

static void die(const char *msg)
{
    fprintf(stderr, "%s: %s\n", prog, msg);
    ERR_print_errors_fp(stderr);
    fflush(stdout);
    /* Other threads may be inside the library: no atexit() handlers. */
    _Exit(EXIT_FAILURE);
}

static void *zalloc(size_t num, size_t size)
{
    void *p = calloc(num > 0 ? num : 1, size);

    if (p == NULL)
        die("out of memory");
    return p;
}

/*
 * A clock of its own: single library calls are timed, and many of them take
 * less than the microsecond that ossl_time_now() of perflib resolves.
 */
#ifdef _WIN32
static LARGE_INTEGER clock_freq;
#endif

static void clock_init(void)
{
#ifdef _WIN32
    QueryPerformanceFrequency(&clock_freq);
#endif
}

static uint64_t now_ns(void)
{
#ifdef _WIN32
    LARGE_INTEGER c;
    uint64_t f = (uint64_t)clock_freq.QuadPart, v;

    QueryPerformanceCounter(&c);
    v = (uint64_t)c.QuadPart;
    return v / f * NS_PER_SEC + v % f * NS_PER_SEC / f;
#else
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * NS_PER_SEC + (uint64_t)ts.tv_nsec;
#endif
}

static double us(uint64_t ns)
{
    return (double)ns / 1e3;
}

/*
 * Wait until |until| (a now_ns() time) and arrive on a busy CPU: the timed
 * call that follows must not start on a core that has just woken up, at
 * whatever clock speed that leaves it. Sleeps until 50 ms before, then spins.
 */
static void spin_until(uint64_t until)
{
    uint64_t now = now_ns();

    if (until > now + 50 * NS_PER_MS)
        OSSL_sleep((until - now - 50 * NS_PER_MS) / NS_PER_MS);
    while (now_ns() < until)
        continue;
}

static int flag_get(int *flag)
{
    int v = 0;

    if (!CRYPTO_atomic_load_int(flag, &v, atomic_lock))
        die("CRYPTO_atomic_load_int");
    return v;
}

static void flag_set(int *flag, int v)
{
    if (!CRYPTO_atomic_store_int(flag, v, atomic_lock))
        die("CRYPTO_atomic_store_int");
}

/* CPUs of the main thread and of the probe thread of expire and rtx, or -1 */
static int pin_main = -1, pin_probe = -1;

#ifdef __linux__
# define PIN_GETOPT "C:"
# define PIN_USAGE_OPT " [-C cpus]"
# define PIN_USAGE_DESC \
    "-C - main[,probe]: the CPU to pin the main thread to and the one for\n" \
    "     the probe thread of expire and rtx (default: the next one)\n"

static void pin_self(int cpu)
{
    cpu_set_t set;

    if (cpu < 0)
        return;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0)
        die("cannot pin a thread to the CPU given with -C");
}
#else
# define PIN_GETOPT ""
# define PIN_USAGE_OPT ""
# define PIN_USAGE_DESC ""

static void pin_self(int cpu)
{
    (void)cpu;
}
#endif

static unsigned int rnd_state = 12345;

static unsigned int rnd(void)
{
    rnd_state ^= rnd_state << 13;
    rnd_state ^= rnd_state >> 17;
    rnd_state ^= rnd_state << 5;
    return rnd_state;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;

    return x < y ? -1 : x > y;
}

static uint64_t median(uint64_t *v, size_t n)
{
    qsort(v, n, sizeof(*v), cmp_u64);
    return v[n / 2];
}

/*
 * Results: one line of name=value fields after what was run, or with -t the
 * bare value of one of them, |field|.
 */
static int num_reported;

/* Is |name| one of the names in |list|, which a space separates? */
static int has_field(const char *list, const char *name)
{
    size_t len = strlen(name);
    const char *p = list;

    if (len == 0 || strchr(name, ' ') != NULL)
        return 0;
    while ((p = strstr(p, name)) != NULL) {
        if ((p == list || p[-1] == ' ') && (p[len] == ' ' || p[len] == '\0'))
            return 1;
        p += len;
    }
    return 0;
}

static void report_start(const char *fmt, ...)
{
    va_list ap;

    num_reported = 0;
    if (terse)
        return;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
}

static void report(const char *name, int precision, double v)
{
    if (!terse)
        printf(" %s=%.*f", name, precision, v);
    else if (strcmp(name, field) == 0)
        printf("%.*f", precision, v);
    else
        return;
    num_reported++;
}

static void report_end(void)
{
    /* The table of modes names a field that the mode does not report. */
    if (num_reported == 0)
        die("nothing to report");
    printf("\n");
}

static const char *version_name(void)
{
    return dtls13 ? "1.3" : "1.2";
}

/* ---- the network ---- */

static BIO_ADDR *make_addr(uint32_t ip, unsigned int port)
{
    BIO_ADDR *a = BIO_ADDR_new();
    unsigned char raw[4], rawport[2];
    unsigned short nport;

    raw[0] = (unsigned char)(ip >> 24);
    raw[1] = (unsigned char)(ip >> 16);
    raw[2] = (unsigned char)(ip >> 8);
    raw[3] = (unsigned char)ip;
    /* network byte order */
    rawport[0] = (unsigned char)(port >> 8);
    rawport[1] = (unsigned char)port;
    memcpy(&nport, rawport, sizeof(nport));
    if (a == NULL || !BIO_ADDR_rawmake(a, AF_INET, raw, sizeof(raw), nport))
        die("cannot make an address");
    return a;
}

static BIO_ADDR *peer_addr(unsigned int idx)
{
    return make_addr(PEER_NET | idx, PEER_PORT);
}

static unsigned int addr_idx(const BIO_ADDR *a)
{
    unsigned char raw[4];
    size_t len = sizeof(raw);

    if (BIO_ADDR_family(a) != AF_INET
        || !BIO_ADDR_rawaddress(a, raw, &len)
        || len != sizeof(raw))
        return IDX_NONE;
    return (unsigned int)raw[1] << 16 | (unsigned int)raw[2] << 8 | raw[3];
}

/* A datagram from |from| arrives at the listener's socket. */
static void inject(const BIO_ADDR *from, const unsigned char *d, size_t len)
{
    BIO_MSG m;
    size_t done = 0;

    memset(&m, 0, sizeof(m));
    m.data = (void *)d;
    m.data_len = len;
    m.peer = srv_addr;
    m.local = (BIO_ADDR *)from;
    if (!BIO_sendmmsg(net, &m, sizeof(m), 1, 0, &done) || done != 1)
        die("the network is full");
}

static DGRAM *dgram_new(const unsigned char *d, size_t len)
{
    DGRAM *g = zalloc(1, sizeof(*g) + len);

    g->len = len;
    memcpy(g->d, d, len);
    return g;
}

/* Hand what the listener has sent to the clients it is addressed to. */
static void drain_net(void)
{
    static unsigned char bufs[BATCH][DGRAM_MAX];
    BIO_MSG m[BATCH];
    size_t n, i;

    for (;;) {
        for (i = 0; i < BATCH; i++) {
            memset(&m[i], 0, sizeof(m[i]));
            m[i].data = bufs[i];
            m[i].data_len = sizeof(bufs[i]);
            m[i].local = net_locals[i];
        }
        n = 0;
        if (!BIO_recvmmsg(net, m, sizeof(m[0]), BATCH, 0, &n) || n == 0)
            break;
        drained += n;
        for (i = 0; i < n; i++) {
            unsigned int idx = addr_idx(net_locals[i]);
            CLIENT *c = idx < tab_n ? ctab[idx] : NULL;

            /* A half-open peer's reply, or a client that is not reading */
            if (c == NULL || c->qlen == CLIENT_QUEUE)
                continue;
            c->q[(c->qhead + c->qlen) % CLIENT_QUEUE]
                = dgram_new(bufs[i], m[i].data_len);
            c->qlen++;
        }
    }
    /* An empty network is reported as an error. */
    ERR_clear_error();
}

/* ---- the clients' BIO ---- */

static int client_bio_write(BIO *b, const char *d, int len)
{
    CLIENT *c = BIO_get_data(b);

    if (c->store) {
        if (c->num_stored == c->max_stored) {
            c->max_stored = c->max_stored == 0 ? 8 : c->max_stored * 2;
            c->stored = realloc(c->stored, c->max_stored * sizeof(DGRAM *));
            if (c->stored == NULL)
                die("out of memory");
        }
        c->stored[c->num_stored++]
            = dgram_new((const unsigned char *)d, (size_t)len);
    } else {
        inject(c->addr, (const unsigned char *)d, (size_t)len);
    }
    c->sent = 1;
    return len;
}

static int client_bio_read(BIO *b, char *buf, int len)
{
    CLIENT *c = BIO_get_data(b);
    DGRAM *g;
    int n;

    BIO_clear_retry_flags(b);
    if (c->qlen == 0) {
        BIO_set_retry_read(b);
        return -1;
    }
    g = c->q[c->qhead];
    c->qhead = (c->qhead + 1) % CLIENT_QUEUE;
    c->qlen--;
    n = (int)g->len < len ? (int)g->len : len;
    memcpy(buf, g->d, (size_t)n);
    free(g);
    return n;
}

static long client_bio_ctrl(BIO *b, int cmd, long num, void *ptr)
{
    (void)b;
    (void)ptr;

    switch (cmd) {
    case BIO_CTRL_FLUSH:
    case BIO_CTRL_DUP:
        return 1;
    case BIO_CTRL_DGRAM_QUERY_MTU:
    case BIO_CTRL_DGRAM_GET_FALLBACK_MTU:
    case BIO_CTRL_DGRAM_GET_MTU:
        return MTU;
    case BIO_CTRL_DGRAM_SET_MTU:
        return num;
    case BIO_CTRL_DGRAM_GET_MTU_OVERHEAD:
        return 28;
    default:
        return 0;
    }
}

static int client_bio_create(BIO *b)
{
    BIO_set_init(b, 1);
    return 1;
}

static CLIENT *client_new(unsigned int idx)
{
    CLIENT *c = zalloc(1, sizeof(*c));
    BIO *b;

    c->idx = idx;
    c->addr = peer_addr(idx);
    c->ssl = SSL_new(cctx);
    b = BIO_new(client_meth);
    if (c->ssl == NULL || b == NULL)
        die("cannot make a client");
    BIO_set_data(b, c);
    SSL_set_bio(c->ssl, b, b);
    SSL_set_connect_state(c->ssl);
    SSL_set_options(c->ssl, SSL_OP_NO_QUERY_MTU);
    SSL_set_mtu(c->ssl, MTU);
    return c;
}

static void client_free(CLIENT *c)
{
    size_t i;

    if (c == NULL)
        return;
    SSL_free(c->ssl);
    BIO_ADDR_free(c->addr);
    while (c->qlen > 0) {
        free(c->q[c->qhead]);
        c->qhead = (c->qhead + 1) % CLIENT_QUEUE;
        c->qlen--;
    }
    for (i = 0; i < c->num_stored; i++)
        free(c->stored[i]);
    free(c->stored);
    free(c);
}

/* ---- setting up ---- */

/* The ClientHello of a real client, for replaying. */
static DGRAM *capture_hello(void)
{
    CLIENT *c = client_new(IDX_CAPTURE);
    DGRAM *g;

    c->store = 1;
    if (SSL_do_handshake(c->ssl) == 1 || c->num_stored != 1)
        die("the ClientHello is not one datagram");
    g = dgram_new(c->stored[0]->d, c->stored[0]->len);
    client_free(c);
    ERR_clear_error();
    return g;
}

/*
 * A listener on one end of a datagram pair, which keeps up to |max_pending|
 * pending connections and room for the connections of |conns| clients.
 */
static void setup(const char *certsdir, size_t conns, size_t max_pending)
{
    int caps = BIO_DGRAM_CAP_HANDLES_DST_ADDR | BIO_DGRAM_CAP_HANDLES_SRC_ADDR
        | BIO_DGRAM_CAP_PROVIDES_SRC_ADDR | BIO_DGRAM_CAP_PROVIDES_DST_ADDR;
    int ver = DTLS1_2_VERSION;
    /* What a burst from every client and the replies to it can take */
    size_t ring = ((size_t)16 << 20) + conns * 8192;
    char *cert, *key;
    BIO_ADDR *local;
    size_t i;

#ifdef DTLS1_3_VERSION
    if (dtls13)
        ver = DTLS1_3_VERSION;
#endif

    atomic_lock = CRYPTO_THREAD_lock_new();
    if (atomic_lock == NULL)
        die("cannot make a lock");

    cert = perflib_mk_file_path(certsdir, CERT_FILE);
    key = perflib_mk_file_path(certsdir, KEY_FILE);
    if (cert == NULL || key == NULL)
        die("out of memory");
    if (!perflib_load_creds(cert, key, &creds)) {
        fprintf(stderr, "%s: cannot load %s and %s\n", prog, cert, key);
        die("certsdir has to be the test/certs directory of OpenSSL");
    }
    free(cert);
    free(key);

    if (!perflib_create_ssl_ctx_pair(DTLS_server_method(),
                                     DTLS_client_method(), ver, ver,
                                     &sctx, &cctx, &creds))
        die("cannot make the SSL_CTX pair");
    if (!SSL_CTX_set1_groups_list(sctx, GROUPS)
        || !SSL_CTX_set1_groups_list(cctx, GROUPS))
        die("cannot set the groups");

    client_meth = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK,
                               "dtls_listener client");
    if (client_meth == NULL
        || !BIO_meth_set_write(client_meth, client_bio_write)
        || !BIO_meth_set_read(client_meth, client_bio_read)
        || !BIO_meth_set_ctrl(client_meth, client_bio_ctrl)
        || !BIO_meth_set_create(client_meth, client_bio_create))
        die("cannot make the client BIO method");

    if (BIO_new_bio_dgram_pair(&srv, ring, &net, ring) != 1)
        die("cannot make the datagram pair");
    /* All four, or the pair refuses to carry local addresses. */
    if (!BIO_dgram_set_caps(srv, caps) || !BIO_dgram_set_caps(net, caps))
        die("cannot set the capabilities of the datagram pair");
    srv_addr = make_addr(0x7f000001u, 54321);
    local = BIO_ADDR_dup(srv_addr);
    if (local == NULL || BIO_dgram_set0_local_addr(srv, local) != 1)
        die("cannot set the listener's address");
    local = make_addr(0x7f000001u, 12345);
    if (BIO_dgram_set0_local_addr(net, local) != 1
        || !BIO_dgram_set_local_addr_enable(net, 1))
        die("cannot set the network's address");
    for (i = 0; i < BATCH; i++)
        if ((net_locals[i] = BIO_ADDR_new()) == NULL)
            die("out of memory");
    if ((accepted_peer = BIO_ADDR_new()) == NULL)
        die("out of memory");

    listener = SSL_new_listener(sctx, 0);
    if (listener == NULL)
        die("cannot make the listener");
    SSL_set_bio(listener, srv, srv);
    if (SSL_listen(listener) != 1)
        die("SSL_listen");
    /* Pending connections stay until a mode wants them gone. */
    if (!SSL_set_value_uint(listener, SSL_VALUE_CLASS_GENERIC,
                            SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS,
                            max_pending)
        || !SSL_set_value_uint(listener, SSL_VALUE_CLASS_GENERIC,
                               SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT,
                               3600 * 1000))
        die("cannot set the listener's limits");

    tab_n = conns;
    ctab = zalloc(conns, sizeof(*ctab));
    stab = zalloc(conns, sizeof(*stab));
    sstate = zalloc(conns, 1);
    marks = zalloc(conns + 1, sizeof(*marks));

    hello = capture_hello();
}

static void teardown(void)
{
    size_t i;

    for (i = 0; i < tab_n; i++) {
        SSL_free(stab[i]);
        client_free(ctab[i]);
    }
    free(ctab);
    free(stab);
    free(sstate);
    free(marks);
    /* Frees |srv| as well. */
    SSL_free(listener);
    BIO_free(net);
    for (i = 0; i < BATCH; i++)
        BIO_ADDR_free(net_locals[i]);
    BIO_ADDR_free(accepted_peer);
    BIO_ADDR_free(srv_addr);
    BIO_meth_free(client_meth);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    perflib_free_creds(&creds);
    free(hello);
    CRYPTO_THREAD_lock_free(atomic_lock);
}

/* ---- the listener on its own ---- */

/* One listener call that is not expected to accept anything, timed. */
static uint64_t tick(void)
{
    uint64_t t0, t1;
    SSL *conn;

    t0 = now_ns();
    conn = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    t1 = now_ns();
    if (conn != NULL)
        die("a connection nobody asked for");
    return t1 - t0;
}

/* Make |n| half-open peers. Returns the time the listener took for them. */
static uint64_t make_stale(size_t n)
{
    uint64_t total = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        BIO_ADDR *a = peer_addr(IDX_STALE + (unsigned int)i);

        inject(a, hello->d, hello->len);
        total += tick();
        BIO_ADDR_free(a);
        if (i % 64 == 63)
            drain_net();
    }
    drain_net();
    return total;
}

/*
 * Up to |max| timed listener calls into |s|, fewer if they take longer than
 * SAMPLE_NS together. With |base| a ClientHello precedes each call: from the
 * peers after |base| in turn, or from a random one of |span| peers there.
 * Returns the number of calls and their total time in |*sum|.
 */
static size_t sample_ticks(uint64_t *s, size_t max, unsigned int base,
                           size_t span, uint64_t *sum)
{
    size_t i;

    *sum = 0;
    for (i = 0; i < max && *sum <= SAMPLE_NS; i++) {
        if (base != IDX_NONE) {
            unsigned int idx = span > 0 ? rnd() % (unsigned int)span
                                        : (unsigned int)i;
            BIO_ADDR *a = peer_addr(base + idx);

            inject(a, hello->d, hello->len);
            BIO_ADDR_free(a);
        }
        s[i] = tick();
        *sum += s[i];
        if (base != IDX_NONE)
            drain_net();
    }
    drain_net();
    return i;
}

static void mode_pend(size_t n)
{
    uint64_t fill, sum, *s;
    size_t k;

    fill = make_stale(n);
    report_start("pend %s N=%zu", version_name(), n);
    report("fill_us_per_hello", 2, us(fill) / (double)n);

    s = zalloc(2000, sizeof(*s));
    /* no datagram: what every call pays for the pending peers */
    k = sample_ticks(s, 2000, IDX_NONE, 0, &sum);
    report("idle_tick_us_med", 2, us(median(s, k)));
    report("idle_tick_us_mean", 2, us(sum) / (double)k);
    /* the same hello once more from a peer that is already pending */
    k = sample_ticks(s, 500, IDX_STALE, n, &sum);
    report("rehello_us_med", 2, us(median(s, k)));
    report("rehello_us_mean", 2, us(sum) / (double)k);
    /* a hello from a new peer while the table is full: refused, no reply */
    k = sample_ticks(s, 500, IDX_OVERCAP, 0, &sum);
    report("overcap_us_med", 2, us(median(s, k)));
    report("overcap_us_mean", 2, us(sum) / (double)k);
    report_end();
    free(s);
}

/*
 * The probe: another thread that needs the listener, briefly, all the time,
 * as an application thread asking for the accept queue would. Only the calls
 * that begin while |probe_go| is set count, however late they return.
 */
static int probe_stop, probe_go;
static uint64_t probe_max, probe_calls, probe_sum;

static void probe_thread(size_t num)
{
    uint64_t t0, d, max = 0, calls = 0, sum = 0;
    size_t queued = 0;
    int go;

    (void)num;
    pin_self(pin_probe);
    while (!flag_get(&probe_stop)) {
        go = flag_get(&probe_go);
        t0 = now_ns();
        queued += SSL_get_accept_connection_queue_len(listener);
        d = now_ns() - t0;
        if (go) {
            if (d > max)
                max = d;
            sum += d;
            calls++;
        }
    }
    if (queued > 0)
        die("a connection nobody asked for");
    probe_max = max;
    probe_calls = calls;
    probe_sum = sum;
}

/* One listener call with the probe running. Returns the time it took. */
static uint64_t probed_tick(void)
{
    struct thread_arg_st arg;
    thread_t th;
    uint64_t t;

    arg.func = probe_thread;
    arg.num = 0;
    flag_set(&probe_stop, 0);
    flag_set(&probe_go, 0);
    if (!perflib_run_thread(&th, &arg))
        die("cannot start the probe thread");
    /* let the probe get going */
    spin_until(now_ns() + 30 * NS_PER_MS);
    flag_set(&probe_go, 1);
    t = tick();
    flag_set(&probe_go, 0);
    flag_set(&probe_stop, 1);
    if (!perflib_wait_for_thread(th))
        die("cannot wait for the probe thread");
    return t;
}

static void report_probe(void)
{
    report("probe_max_wait_us", 1, us(probe_max));
    report("probe_calls", 0, (double)probe_calls);
    report("probe_mean_us", 3,
           probe_calls > 0 ? us(probe_sum) / (double)probe_calls : 0.0);
}

/* The calls after the timed one: the first, and the median of |k|. */
static void report_next_ticks(size_t k)
{
    uint64_t *s = zalloc(k, sizeof(*s)), first;
    size_t i;

    for (i = 0; i < k; i++)
        s[i] = tick();
    first = s[0];
    report("next_first_us", 2, us(first));
    report("next_med_us", 3, us(median(s, k)));
    free(s);
}

static void mode_expire(size_t n)
{
    uint64_t t;

    make_stale(n);
    if (!SSL_set_value_uint(listener, SSL_VALUE_CLASS_GENERIC,
                            SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT, 1))
        die("cannot set the pending timeout");
    t = probed_tick();
    drain_net();
    report_start("expire %s N=%zu", version_name(), n);
    report("tick_us", 1, us(t));
    report("us_per_conn", 3, us(t) / (double)n);
    report_probe();
    report_next_ticks(2000);
    report_end();
}

static void mode_rtx(size_t n)
{
    uint64_t t, fill0, fill1;
    size_t before, sent;

    fill0 = now_ns();
    make_stale(n);
    fill1 = now_ns();
    /* The timers must not start to fire while the peers are still made. */
    if (fill1 - fill0 > RTX_FIRST_NS * 9 / 10)
        die("making the half-open peers took too long, use fewer (-p)");
    /*
     * Every timer is due once the first retransmission time has passed since
     * the last peer was made. probed_tick() spins 30 ms more before its call.
     */
    spin_until(fill1 + RTX_FIRST_NS + 20 * NS_PER_MS);
    drain_net();
    before = drained;
    t = probed_tick();
    drain_net();
    sent = drained - before;
    report_start("rtx %s N=%zu", version_name(), n);
    report("fill_ms", 1, (double)(fill1 - fill0) / 1e6);
    report("tick_us", 1, us(t));
    report("retransmits", 0, (double)sent);
    report("us_per_rtx", 3, sent > 0 ? us(t) / (double)sent : 0.0);
    report_probe();
    report_next_ticks(2000);
    report_end();
}

/* ---- handshakes ---- */

static void client_step(CLIENT *c)
{
    int ret, err;

    if (c->done)
        return;
    c->sent = 0;
    ret = SSL_do_handshake(c->ssl);
    if (ret == 1) {
        c->done = 1;
    } else {
        err = SSL_get_error(c->ssl, ret);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
            die("a client's handshake failed");
    }
    if (c->sent)
        marks[num_marks++] = c->idx;
}

static void server_step(unsigned int idx)
{
    int ret, err;

    if (sstate[idx] != 1)
        return;
    ret = SSL_do_handshake(stab[idx]);
    if (ret == 1) {
        sstate[idx] = 2;
        srv_done++;
        return;
    }
    err = SSL_get_error(stab[idx], ret);
    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
        die("the server's handshake failed");
}

/* The server's turn: accept what is ready, then serve what got input. */
static void server_service(void)
{
    SSL *conn;
    size_t i;

    do {
        while ((conn = SSL_accept_connection(listener,
                                             SSL_ACCEPT_CONNECTION_NO_BLOCK))
               != NULL) {
            unsigned int idx;

            if (!SSL_get_peer_addr(conn, accepted_peer))
                die("an accepted connection has no peer address");
            idx = addr_idx(accepted_peer);
            if (idx >= tab_n || stab[idx] != NULL)
                die("accepted an unknown peer, or a peer twice");
            stab[idx] = conn;
            sstate[idx] = 1;
            server_step(idx);
        }
    } while (BIO_pending(srv) > 0);
    for (i = 0; i < num_marks; i++)
        server_step(marks[i]);
    num_marks = 0;
}

/*
 * Clients [lo, hi) handshake to completion. With |interleave| the server
 * runs after every client that sent something, else after all of them had a
 * turn. Returns the time spent in the server's calls.
 */
static uint64_t run_wave(unsigned int lo, unsigned int hi, int interleave)
{
    unsigned int i, left = hi - lo, rounds = 0;
    size_t target = srv_done + (hi - lo);
    uint64_t t0, acc = 0;

    for (i = lo; i < hi; i++)
        ctab[i] = client_new(i);

    while (left > 0 || srv_done < target) {
        if (++rounds > WAVE_ROUNDS)
            die("the handshakes do not complete");
        left = 0;
        for (i = lo; i < hi; i++) {
            if (!ctab[i]->done) {
                client_step(ctab[i]);
                if (!ctab[i]->done)
                    left++;
            }
            if (interleave && num_marks > 0) {
                t0 = now_ns();
                server_service();
                acc += now_ns() - t0;
                drain_net();
            }
        }
        t0 = now_ns();
        server_service();
        acc += now_ns() - t0;
        drain_net();
    }
    return acc;
}

static void mode_hs(size_t c, size_t p, size_t w, int interleave)
{
    uint64_t acc = 0, tfree = 0, t0;
    size_t done = 0;
    unsigned int i;

    make_stale(p);
    while (done < w) {
        acc += run_wave(0, (unsigned int)c, interleave);
        t0 = now_ns();
        for (i = 0; i < c; i++) {
            SSL_free(stab[i]);
            stab[i] = NULL;
            sstate[i] = 0;
        }
        tfree += now_ns() - t0;
        for (i = 0; i < c; i++) {
            client_free(ctab[i]);
            ctab[i] = NULL;
        }
        drain_net();
        done += c;
    }
    report_start("hs %s %s C=%zu P=%zu", version_name(),
                 interleave ? "trickle" : "burst", c, p);
    report("handshakes", 0, (double)done);
    report("server_us_per_hs", 1, us(acc) / (double)done);
    report("hs_per_sec", 0, (double)done * 1e9 / (double)acc);
    report("free_us", 2, us(tfree) / (double)done);
    report_end();
}

/* ---- established connections ---- */

static void establish(size_t e)
{
    unsigned int lo, hi;

    for (lo = 0; lo < e; lo = hi) {
        hi = e - lo > WAVE ? lo + WAVE : (unsigned int)e;
        run_wave(lo, hi, 0);
    }
}

static void client_write(CLIENT *c, const unsigned char *payload)
{
    if (SSL_write(c->ssl, payload, PAYLOAD) != PAYLOAD)
        die("a client cannot write");
}

/* Let the clients take in what the server has sent them so far. */
static void clients_read(size_t e)
{
    unsigned char buf[DGRAM_MAX];
    size_t i;

    drain_net();
    for (i = 0; i < e; i++)
        if (SSL_read(ctab[i]->ssl, buf, sizeof(buf)) <= 0)
            ERR_clear_error();
}

static void mode_est(size_t e, size_t p, size_t r, int interleave,
                     int accept_first)
{
    unsigned char payload[PAYLOAD], buf[DGRAM_MAX];
    uint64_t acc = 0, t0;
    size_t i, round, got = 0, miss = 0;
    int n, tries;

    memset(payload, 0x5a, sizeof(payload));
    establish(e);
    make_stale(p);

    for (round = 0; round < r + WARM_ROUNDS; round++) {
        int timed = round >= WARM_ROUNDS;

        if (!interleave)
            for (i = 0; i < e; i++)
                client_write(ctab[i], payload);
        for (i = 0; i < e; i++) {
            if (interleave)
                client_write(ctab[i], payload);
            t0 = now_ns();
            if (accept_first
                && SSL_accept_connection(listener,
                                         SSL_ACCEPT_CONNECTION_NO_BLOCK)
                   != NULL)
                die("a connection nobody asked for");
            /* A read can be used up by a handshake or an ACK record. */
            n = 0;
            for (tries = 0; tries < 4 && n != PAYLOAD; tries++)
                n = SSL_read(stab[i], buf, sizeof(buf));
            if (!timed)
                continue;
            acc += now_ns() - t0;
            if (n == PAYLOAD)
                got++;
            else
                miss++;
        }
        /* Tickets and ACKs go to the clients while it costs nothing. */
        if (timed)
            drain_net();
        else
            clients_read(e);
    }
    report_start("est %s %s%s E=%zu P=%zu", version_name(),
                 interleave ? "trickle" : "burst", accept_first ? "+poll" : "",
                 e, p);
    report("records", 0, (double)got);
    report("miss", 0, (double)miss);
    report("server_us_per_record", 3, us(acc) / (double)(got + miss));
    report_end();
}

/* ---- established connections, several threads ---- */

static size_t mt_threads, mt_conns, mt_rounds;
static size_t *mt_got;
static int mt_ready;
/* Held for writing by the main thread until every thread waits for it */
static CRYPTO_RWLOCK *mt_gate;

/* Thread |num| serves the connections num, num + threads, ... */
static void mt_worker(size_t num)
{
    unsigned char buf[DGRAM_MAX];
    unsigned char *have = zalloc(mt_conns, 1);
    size_t i, round, left, got = 0;
    int ready;

    if (!CRYPTO_atomic_add(&mt_ready, 1, &ready, atomic_lock)
        || !CRYPTO_THREAD_read_lock(mt_gate)
        || !CRYPTO_THREAD_unlock(mt_gate))
        die("a thread cannot wait for the start");

    for (round = 0; round < mt_rounds; round++) {
        left = 0;
        for (i = num; i < mt_conns; i += mt_threads) {
            DGRAM *g = ctab[i]->stored[round];

            inject(ctab[i]->addr, g->d, g->len);
            have[i] = 0;
            left++;
        }
        while (left > 0) {
            for (i = num; i < mt_conns; i += mt_threads) {
                if (have[i])
                    continue;
                if (SSL_read(stab[i], buf, sizeof(buf)) == PAYLOAD) {
                    have[i] = 1;
                    left--;
                    got++;
                }
            }
        }
    }
    /* Stored once: the counters share cache lines. */
    mt_got[num] = got;
    free(have);
}

static void mode_mt(size_t e, size_t p, size_t r, size_t threads)
{
    unsigned char payload[PAYLOAD], buf[DGRAM_MAX];
    struct thread_arg_st *args = zalloc(threads, sizeof(*args));
    thread_t *th = zalloc(threads, sizeof(*th));
    size_t i, round, total = 0;
    uint64_t t0, dt;

    memset(payload, 0x5a, sizeof(payload));
    establish(e);
    make_stale(p);

    /* Warm up and see off the handshake, on one thread. */
    for (round = 0; round < WARM_ROUNDS; round++) {
        for (i = 0; i < e; i++) {
            client_write(ctab[i], payload);
            if (SSL_read(stab[i], buf, sizeof(buf)) <= 0)
                ERR_clear_error();
        }
        clients_read(e);
    }
    /* Make the records now, so that the clients' work is not timed. */
    for (i = 0; i < e; i++) {
        ctab[i]->store = 1;
        for (round = 0; round < r; round++)
            client_write(ctab[i], payload);
        if (ctab[i]->num_stored != r)
            die("a record is not one datagram");
    }

    mt_threads = threads;
    mt_conns = e;
    mt_rounds = r;
    mt_got = zalloc(threads, sizeof(*mt_got));
    mt_gate = CRYPTO_THREAD_lock_new();
    if (mt_gate == NULL || !CRYPTO_THREAD_write_lock(mt_gate))
        die("cannot make a lock");
    for (i = 0; i < threads; i++) {
        args[i].func = mt_worker;
        args[i].num = i;
        if (!perflib_run_thread(&th[i], &args[i]))
            die("cannot start a thread");
    }
    while (flag_get(&mt_ready) < (int)threads)
        OSSL_sleep(1);
    t0 = now_ns();
    if (!CRYPTO_THREAD_unlock(mt_gate))
        die("cannot start the threads");
    for (i = 0; i < threads; i++) {
        if (!perflib_wait_for_thread(th[i]))
            die("cannot wait for a thread");
        total += mt_got[i];
    }
    dt = now_ns() - t0;

    report_start("mt %s E=%zu P=%zu T=%zu", version_name(), e, p, threads);
    report("records", 0, (double)total);
    report("krecords_per_sec", 0, (double)total * 1e6 / (double)dt);
    report_end();

    CRYPTO_THREAD_lock_free(mt_gate);
    free(mt_got);
    free(th);
    free(args);
}

/* ---- command line ---- */

static void usage(void)
{
    size_t i;

    fprintf(stderr,
            "Usage: %s [-t] [-f field] [-V] [-v version] [-m mode] [-c conns]\n"
            "       [-p pending] [-n count] [-i] [-a]" PIN_USAGE_OPT
            " certsdir [threadcount]\n"
            "-t - terse output: the bare value of one field\n"
            "-f - the field that -t prints, one of the mode's fields below\n"
            "-V - print version information and exit\n"
            "-v - DTLS version: 1.2 or 1.3 (default: 1.3)\n"
            "-m - what to measure: pend, expire, rtx, hs, est (default)"
            " or mt\n"
            "-c - connections: in flight at a time (hs), established"
            " (est, mt)\n"
            "-p - half-open peers pending at the listener\n"
            "-n - handshakes in all (hs), records per connection (est, mt)\n"
            "-i - the server runs after every datagram from a client, not\n"
            "     after one from each of them (hs, est)\n"
            "-a - call SSL_accept_connection() before every read (est)\n"
            PIN_USAGE_DESC
            "certsdir - directory with " CERT_FILE " and\n"
            "           " KEY_FILE "\n"
            "threadcount - number of server threads (mt, default: 1)\n"
            "\nThe options a mode takes, with their defaults, and its fields:\n",
            prog);
    for (i = 0; i < ARRAY_SIZE(modes); i++) {
        const char *opts = modes[i].opts;

        fprintf(stderr, "  %-6s", modes[i].name);
        if (strchr(opts, 'c') != NULL)
            fprintf(stderr, " -c %zu", modes[i].conns);
        if (strchr(opts, 'p') != NULL)
            fprintf(stderr, " -p %zu", modes[i].pending);
        if (strchr(opts, 'n') != NULL)
            fprintf(stderr, " -n %zu", modes[i].count);
        if (strchr(opts, 'i') != NULL)
            fprintf(stderr, " [-i]");
        if (strchr(opts, 'a') != NULL)
            fprintf(stderr, " [-a]");
        fprintf(stderr, " -f %s\n         of: %s\n", modes[i].field,
                modes[i].fields);
    }
}

static int parse_num(const char *arg, size_t min, size_t max, size_t *out)
{
    char *end;
    unsigned long v = strtoul(arg, &end, 10);

    if (*arg == '\0' || *arg == '-' || *end != '\0' || v < min || v > max)
        return 0;
    *out = (size_t)v;
    return 1;
}

int main(int argc, char *argv[])
{
    bench_mode_t mode = MODE_EST;
    const char *mode_arg = NULL, *version_arg = NULL, *certsdir;
    /* mode options that were given, for checking them against the mode */
    char given[8] = "";
    size_t num_given = 0, conns = 0, pending = 0, count = 0, threads = 1;
    size_t i;
    int interleave = 0, accept_first = 0;
    int opt, ok = 1;

    prog = basename(argv[0]);

    while ((opt = getopt(argc, argv, "tf:Vv:m:c:p:n:ia" PIN_GETOPT)) != -1) {
        switch (opt) {
        case 't':
            terse = 1;
            break;
        case 'f':
            field = optarg;
            break;
        case 'V':
            perflib_print_version(prog);
            return EXIT_SUCCESS;
        case 'v':
            version_arg = optarg;
            break;
        case 'm':
            mode_arg = optarg;
            break;
        case 'c':
            ok = parse_num(optarg, 1, MAX_PEERS, &conns);
            break;
        case 'p':
            ok = parse_num(optarg, 0, MAX_PEERS, &pending);
            break;
        case 'n':
            ok = parse_num(optarg, 1, (size_t)1 << 30, &count);
            break;
        case 'i':
            interleave = 1;
            break;
        case 'a':
            accept_first = 1;
            break;
#ifdef __linux__
        case 'C': {
            char *end;

            pin_main = (int)strtol(optarg, &end, 10);
            pin_probe = *end == ',' ? atoi(end + 1) : pin_main + 1;
            ok = end != optarg && pin_main >= 0 && pin_probe >= 0;
            break;
        }
#endif
        default:
            usage();
            return EXIT_FAILURE;
        }
        if (!ok) {
            fprintf(stderr, "%s: bad argument to -%c: %s\n", prog, opt,
                    optarg);
            return EXIT_FAILURE;
        }
        if (strchr("cpnia", opt) != NULL && strchr(given, opt) == NULL
            && num_given < sizeof(given) - 1) {
            given[num_given++] = (char)opt;
            given[num_given] = '\0';
        }
    }

    if (mode_arg != NULL) {
        for (i = 0; i < ARRAY_SIZE(modes); i++)
            if (strcmp(mode_arg, modes[i].name) == 0)
                break;
        if (i == ARRAY_SIZE(modes)) {
            fprintf(stderr, "%s: unknown mode %s\n", prog, mode_arg);
            return EXIT_FAILURE;
        }
        mode = (bench_mode_t)i;
    }
    for (i = 0; i < num_given; i++) {
        if (strchr(modes[mode].opts, given[i]) == NULL) {
            fprintf(stderr, "%s: -%c means nothing to mode %s\n", prog,
                    given[i], modes[mode].name);
            return EXIT_FAILURE;
        }
    }
    if (field == NULL) {
        field = modes[mode].field;
    } else if (!has_field(modes[mode].fields, field)) {
        fprintf(stderr, "%s: mode %s has no field %s, its fields are:\n%s\n",
                prog, modes[mode].name, field, modes[mode].fields);
        return EXIT_FAILURE;
    }
    if (strchr(given, 'c') == NULL)
        conns = modes[mode].conns;
    if (strchr(given, 'p') == NULL)
        pending = modes[mode].pending;
    if (strchr(given, 'n') == NULL)
        count = modes[mode].count;

    dtls13 = 1;
    if (version_arg != NULL) {
        if (strcmp(version_arg, "1.2") == 0) {
            dtls13 = 0;
        } else if (strcmp(version_arg, "1.3") != 0) {
            fprintf(stderr, "%s: unsupported version %s, expected 1.2 or"
                    " 1.3\n", prog, version_arg);
            return EXIT_FAILURE;
        }
    }
#if !defined(DTLS1_3_VERSION) || defined(OPENSSL_NO_DTLS1_3)
    if (dtls13 && version_arg != NULL) {
        fprintf(stderr, "%s: this OpenSSL has no DTLS 1.3\n", prog);
        return EXIT_FAILURE;
    }
    dtls13 = 0;
#endif

    if (argv[optind] == NULL) {
        fprintf(stderr, "%s: certsdir is missing\n", prog);
        usage();
        return EXIT_FAILURE;
    }
    certsdir = argv[optind++];
    if (argv[optind] != NULL
        && !parse_num(argv[optind++], 1, 1024, &threads)) {
        fprintf(stderr, "%s: threadcount must be between 1 and 1024\n", prog);
        return EXIT_FAILURE;
    }
    if (argv[optind] != NULL) {
        usage();
        return EXIT_FAILURE;
    }
    if (mode != MODE_MT && threads != 1) {
        fprintf(stderr, "%s: mode %s runs on one thread\n", prog,
                modes[mode].name);
        return EXIT_FAILURE;
    }
    if (mode == MODE_MT && threads > conns) {
        fprintf(stderr, "%s: more threads than connections\n", prog);
        return EXIT_FAILURE;
    }
    if (mode <= MODE_RTX && pending == 0) {
        fprintf(stderr, "%s: mode %s needs half-open peers (-p)\n", prog,
                modes[mode].name);
        return EXIT_FAILURE;
    }

    clock_init();
    pin_self(pin_main);

    switch (mode) {
    case MODE_PEND:
    case MODE_EXPIRE:
        setup(certsdir, 0, pending);
        if (mode == MODE_PEND)
            mode_pend(pending);
        else
            mode_expire(pending);
        break;
    case MODE_RTX:
        /* Room for the listener to keep them all while they retransmit. */
        setup(certsdir, 0, pending + 64);
        mode_rtx(pending);
        break;
    case MODE_HS:
        setup(certsdir, conns, pending + conns + 64);
        mode_hs(conns, pending, count, interleave);
        break;
    case MODE_EST:
        setup(certsdir, conns, pending + WAVE + 64);
        mode_est(conns, pending, count, interleave, accept_first);
        break;
    case MODE_MT:
        setup(certsdir, conns, pending + WAVE + 64);
        mode_mt(conns, pending, count, threads);
        break;
    default:
        return EXIT_FAILURE;
    }

    teardown();
    return EXIT_SUCCESS;
}
