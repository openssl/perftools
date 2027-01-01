/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * Perf test for a QUIC server: SSL_new_listener() on a QUIC method,
 * SSL_accept_connection(), the connections it hands out and their streams.
 * Public API only.
 *
 * What is measured, and why
 *
 * A QUIC server has one UDP socket for all its peers, and much of what it
 * does for a datagram is bookkeeping, not cryptography. It finds the
 * connection by the connection ID in the datagram and checks whether the
 * datagram is a stateless reset. In the connection it finds the stream that
 * a frame names, as a connection carries many streams, which come and go. It
 * remembers every packet it sends until the peer acknowledges it. And it
 * enters all of that when a connection or a stream begins and removes it
 * when it ends. The test times what a server does for its clients in the
 * four situations where one of these dominates: connections that come and
 * go, datagrams to many connections, streams that come and go, and data
 * that is sent.
 *
 * How it is measured
 *
 * One in-memory datagram pair stands in for the network, so the figures are
 * the cost of the library without the kernel. The listener owns one end. The
 * test injects the clients' datagrams at the other end under their source
 * addresses and hands whatever the server sends to the client it is
 * addressed to. Clients are real QUIC clients, each on a BIO of its own, and
 * the clock runs only in the server's calls.
 *
 * The server handles events in one place, as a server with many connections
 * has to: its connections are in the explicit event handling mode, and it
 * calls SSL_handle_events() on the listener when datagrams have arrived and
 * after it has written. The calls on a connection or a stream then only move
 * data.
 *
 * Modes, each with the question it answers.
 *
 *   hs       What does a connection cost the server from the first datagram
 *            to SSL_free(), and does it cost more when the server has many
 *            connections already? -n full handshakes, -c of them in flight
 *            at a time, with -e established connections that stay idle.
 *            Timed: the server's event handling, SSL_accept_connection() and
 *            SSL_do_handshake() of its connections, and SSL_free() of them.
 *   est      What does it cost to receive a datagram when all connections
 *            get theirs from one socket? -n records, one to a datagram, to a
 *            stream of each of -c established connections. Timed: the
 *            server's event handling and SSL_read() of its streams.
 *   streams  What does a stream cost the server? -n requests on each of -c
 *            connections, each request on a stream of its own, -s of them
 *            open at a time on a connection. The server reads the request,
 *            writes a response, concludes the stream and frees it. Timed:
 *            the server's event handling, SSL_accept_stream(), SSL_read(),
 *            SSL_write(), SSL_stream_conclude() and SSL_free() of the
 *            streams.
 *   send     What does it cost the server to send data? -n MiB on a stream
 *            of each of -c connections, -w KiB with every write, which the
 *            clients read and acknowledge. Timed: SSL_write() of the
 *            server's streams and its event handling.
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
#include <openssl/quic.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include "perflib/perflib.h"

/*
 * An EC certificate, an X25519 key exchange and AES-128-GCM keep the share
 * of the cryptography small next to what the server does besides. Both files
 * are in the test/certs directory of OpenSSL.
 */
#define CERT_FILE "server-ecdsa-cert.pem"
#define KEY_FILE "server-ecdsa-key.pem"
#define GROUPS "?X25519:P-256"
#define CIPHERSUITE "TLS_AES_128_GCM_SHA256"

#define DGRAM_MAX 2048
/* Datagrams taken from the network at a time */
#define BATCH 32
/* Application data per record, request and response */
#define PAYLOAD 64
/* What a client reads at a time of the data the server sends */
#define CHUNK 16384
/* Untimed rounds before the timed ones */
#define WARM_ROUNDS 4
/* Connections established at a time, but for the ones that hs times */
#define WAVE 64
/* Rounds of a wave of handshakes before it counts as stuck */
#define WAVE_ROUNDS 200
/* Streams a peer may have open at a time: the library's limit */
#define MAX_OPEN_STREAMS 100
#define NS_PER_SEC ((uint64_t)1000000000)
/* An exchange in which nothing moves for this long counts as stuck */
#define STALL_NS (NS_PER_SEC * 5)
/*
 * A connection is closed when it has been idle for 30 seconds: the ones that
 * hs keeps idle must not have to wait for longer than this.
 */
#define IDLE_NS (NS_PER_SEC * 20)

/*
 * A peer is the address 10.x.y.z, port 4000; its index is the 24 bits x.y.z.
 */
#define PEER_NET 0x0a000000u
#define PEER_PORT 4000
#define IDX_NONE 0xffffffffu
#define MAX_PEERS 0x10000u

typedef struct dgram_st DGRAM;

struct dgram_st {
    DGRAM *next;
    size_t len;
    unsigned char d[1];
};

typedef struct {
    SSL *ssl;
    BIO_ADDR *addr;
    unsigned int idx;
    /* datagrams from the server that the client has not read yet */
    DGRAM *qhead, **qtail;
    /* handshake complete */
    int done;
    /* the stream of est and send */
    SSL *stream;
    /* streams: the open ones, and how many were opened in all */
    SSL *open[MAX_OPEN_STREAMS];
    size_t num_open, opened;
} CLIENT;

typedef enum {
    MODE_HS = 0,
    MODE_EST,
    MODE_STREAMS,
    MODE_SEND,
    MODE_END
} bench_mode_t;

static const struct {
    const char *name;
    /* the options that mean something to the mode */
    const char *opts;
    size_t conns, idle, streams, count, write;
    /* the field that -t prints unless -f names another, and all the fields */
    const char *field, *fields;
} modes[] = {
    [MODE_HS]      = { "hs", "cen", 16, 0, 0, 1024, 0, "server_us_per_hs",
                       "handshakes server_us_per_hs hs_per_sec free_us" },
    [MODE_EST]     = { "est", "cn", 32, 0, 0, 4000, 0, "server_us_per_record",
                       "records miss server_us_per_record" },
    [MODE_STREAMS] = { "streams", "csn", 1, 0, 64, 100000, 0,
                       "server_us_per_stream",
                       "streams server_us_per_stream streams_per_sec" },
    [MODE_SEND]    = { "send", "cnw", 1, 0, 0, 256, 16,
                       "server_us_per_dgram",
                       "mbytes dgrams server_us_per_dgram mbytes_per_sec" },
};

static const char *prog;
static int terse;
/* The one field that terse output prints */
static const char *field;

static const unsigned char alpn[] = { 4, 'p', 'e', 'r', 'f' };

static SSL_CTX *sctx, *cctx;
static PERFLIB_CREDS creds;
static BIO_METHOD *client_meth;
/* The listener's end of the network and the test's end */
static BIO *srv, *net;
static BIO_ADDR *srv_addr;
static BIO_ADDR *net_locals[BATCH];
static SSL *listener;

/* Clients by peer index, and the server's connections as it accepted them */
static CLIENT **ctab;
static SSL **stab;
/* The server's stream of est and send on each of its connections */
static SSL **sstream;
/* The server's connections whose handshake is complete */
static unsigned char *sdone;
static size_t tab_n, num_accepted, srv_done;

/* Datagrams the server has sent, whoever they were for */
static uint64_t drained;

static void die(const char *msg)
{
    fprintf(stderr, "%s: %s\n", prog, msg);
    ERR_print_errors_fp(stderr);
    fflush(stdout);
    exit(EXIT_FAILURE);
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

#ifdef __linux__
# define PIN_GETOPT "C:"
# define PIN_USAGE_OPT " [-C cpu]"
# define PIN_USAGE_DESC "-C - the CPU to pin the test to\n"

static void pin_self(int cpu)
{
    cpu_set_t set;

    if (cpu < 0)
        return;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0)
        die("cannot pin the test to the CPU given with -C");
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

/* Hand what the server has sent to the clients it is addressed to. */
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
            DGRAM *g;

            /* A client that is gone */
            if (c == NULL)
                continue;
            g = zalloc(1, sizeof(*g) + m[i].data_len);
            g->len = m[i].data_len;
            memcpy(g->d, bufs[i], g->len);
            *c->qtail = g;
            c->qtail = &g->next;
        }
    }
    /* An empty network is reported as an error. */
    ERR_clear_error();
}

/* ---- the clients' BIO ---- */

#define MSG_AT(msg, stride, i) ((BIO_MSG *)((char *)(msg) + (i) * (stride)))

static int client_bio_sendmmsg(BIO *b, BIO_MSG *msg, size_t stride,
                               size_t num_msg, uint64_t flags,
                               size_t *msgs_processed)
{
    CLIENT *c = BIO_get_data(b);
    size_t i;

    (void)flags;
    for (i = 0; i < num_msg; i++) {
        BIO_MSG *m = MSG_AT(msg, stride, i);

        inject(c->addr, m->data, m->data_len);
    }
    *msgs_processed = num_msg;
    return 1;
}

static int client_bio_recvmmsg(BIO *b, BIO_MSG *msg, size_t stride,
                               size_t num_msg, uint64_t flags,
                               size_t *msgs_processed)
{
    CLIENT *c = BIO_get_data(b);
    size_t i;

    (void)flags;
    for (i = 0; i < num_msg && c->qhead != NULL; i++) {
        BIO_MSG *m = MSG_AT(msg, stride, i);
        DGRAM *g = c->qhead;

        if ((c->qhead = g->next) == NULL)
            c->qtail = &c->qhead;
        if (g->len < m->data_len)
            m->data_len = g->len;
        memcpy(m->data, g->d, m->data_len);
        m->flags = 0;
        if (m->peer != NULL && !BIO_ADDR_copy(m->peer, srv_addr))
            die("cannot copy an address");
        free(g);
    }
    *msgs_processed = i;
    if (i == 0) {
        /* Nothing has arrived: try again later. */
        ERR_raise(ERR_LIB_BIO, BIO_R_NON_FATAL);
        return 0;
    }
    return 1;
}

/* No control is supported: the QUIC stack takes its defaults. */
static long client_bio_ctrl(BIO *b, int cmd, long num, void *ptr)
{
    (void)b;
    (void)num;
    (void)ptr;

    return cmd == BIO_CTRL_FLUSH;
}

static int client_bio_create(BIO *b)
{
    BIO_set_init(b, 1);
    return 1;
}

/*
 * Events are handled when the test says so, with SSL_handle_events(), and
 * not in every call.
 */
static int set_explicit_events(SSL *ssl)
{
    return SSL_set_event_handling_mode(ssl,
                                       SSL_VALUE_EVENT_HANDLING_MODE_EXPLICIT);
}

static CLIENT *client_new(unsigned int idx)
{
    CLIENT *c = zalloc(1, sizeof(*c));
    BIO *b;

    c->idx = idx;
    c->addr = make_addr(PEER_NET | idx, PEER_PORT);
    c->qtail = &c->qhead;
    c->ssl = SSL_new(cctx);
    b = BIO_new(client_meth);
    if (c->ssl == NULL || b == NULL)
        die("cannot make a client");
    BIO_set_data(b, c);
    SSL_set_bio(c->ssl, b, b);
    if (!SSL_set_blocking_mode(c->ssl, 0)
        || !SSL_set1_initial_peer_addr(c->ssl, srv_addr)
        || !SSL_set_default_stream_mode(c->ssl, SSL_DEFAULT_STREAM_MODE_NONE)
        || !set_explicit_events(c->ssl))
        die("cannot set up a client");
    SSL_set_connect_state(c->ssl);
    return c;
}

static void client_free(CLIENT *c)
{
    size_t i;

    if (c == NULL)
        return;
    for (i = 0; i < c->num_open; i++)
        SSL_free(c->open[i]);
    SSL_free(c->stream);
    SSL_free(c->ssl);
    BIO_ADDR_free(c->addr);
    while (c->qhead != NULL) {
        DGRAM *g = c->qhead;

        c->qhead = g->next;
        free(g);
    }
    free(c);
}

/* ---- setting up ---- */

static int alpn_select(SSL *ssl, const unsigned char **out,
                       unsigned char *outlen, const unsigned char *in,
                       unsigned int inlen, void *arg)
{
    (void)ssl;
    (void)arg;

    if (SSL_select_next_proto((unsigned char **)out, outlen, alpn,
                              sizeof(alpn), in, inlen)
        != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    return SSL_TLSEXT_ERR_OK;
}

/*
 * A listener on one end of a datagram pair, with room for the connections of
 * |conns| clients, |inflight| of which shake hands at a time.
 */
static void setup(const char *certsdir, size_t conns, size_t inflight)
{
    int caps = BIO_DGRAM_CAP_HANDLES_DST_ADDR | BIO_DGRAM_CAP_HANDLES_SRC_ADDR
        | BIO_DGRAM_CAP_PROVIDES_SRC_ADDR | BIO_DGRAM_CAP_PROVIDES_DST_ADDR;
    /* What a burst from every client and the replies to it can take */
    size_t ring = ((size_t)16 << 20) + conns * 8192;
    char *cert, *key;
    BIO_ADDR *local;
    size_t i;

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

    if (!perflib_create_ssl_ctx_pair(OSSL_QUIC_server_method(),
                                     OSSL_QUIC_client_method(), 0, 0,
                                     &sctx, &cctx, &creds))
        die("cannot make the SSL_CTX pair");
    if (!SSL_CTX_set1_groups_list(sctx, GROUPS)
        || !SSL_CTX_set1_groups_list(cctx, GROUPS)
        || !SSL_CTX_set_ciphersuites(sctx, CIPHERSUITE)
        || !SSL_CTX_set_ciphersuites(cctx, CIPHERSUITE))
        die("cannot set the groups and the ciphersuite");
    /* QUIC does not do without ALPN. */
    SSL_CTX_set_alpn_select_cb(sctx, alpn_select, NULL);
    if (SSL_CTX_set_alpn_protos(cctx, alpn, sizeof(alpn)) != 0)
        die("cannot set the ALPN");

    client_meth = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK,
                               "quic_server client");
    if (client_meth == NULL
        || !BIO_meth_set_sendmmsg(client_meth, client_bio_sendmmsg)
        || !BIO_meth_set_recvmmsg(client_meth, client_bio_recvmmsg)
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

    listener = SSL_new_listener(sctx, 0);
    if (listener == NULL)
        die("cannot make the listener");
    SSL_set_bio(listener, srv, srv);
    if (!SSL_set_blocking_mode(listener, 0))
        die("cannot set up the listener");
    if (SSL_listen(listener) != 1)
        die("SSL_listen");
#ifdef SSL_VALUE_QUIC_MAX_PENDING_CONNS
    /* No handshake of a wave is to be refused. */
    if (!SSL_set_value_uint(listener, SSL_VALUE_CLASS_GENERIC,
                            SSL_VALUE_QUIC_MAX_PENDING_CONNS, inflight + 64))
        die("cannot set the listener's limit of pending connections");
#else
    (void)inflight;
#endif

    tab_n = conns;
    ctab = zalloc(conns, sizeof(*ctab));
    stab = zalloc(conns, sizeof(*stab));
    sstream = zalloc(conns, sizeof(*sstream));
    sdone = zalloc(conns, 1);
}

static void teardown(void)
{
    size_t i;

    for (i = 0; i < tab_n; i++) {
        SSL_free(sstream[i]);
        SSL_free(stab[i]);
        client_free(ctab[i]);
    }
    free(ctab);
    free(stab);
    free(sstream);
    free(sdone);
    /* Frees |srv| as well. */
    SSL_free(listener);
    BIO_free(net);
    for (i = 0; i < BATCH; i++)
        BIO_ADDR_free(net_locals[i]);
    BIO_ADDR_free(srv_addr);
    BIO_meth_free(client_meth);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    perflib_free_creds(&creds);
}

/* ---- the two sides ---- */

/*
 * The server handles events: it takes in the datagrams that have arrived,
 * a batch with every call, and sends what is due.
 */
static void server_events(void)
{
    do {
        if (!SSL_handle_events(listener))
            die("SSL_handle_events");
    } while (BIO_pending(srv) > 0);
}

/*
 * A client takes in what has arrived for it, a batch with every call, and
 * sends what is due.
 */
static void client_events(CLIENT *c)
{
    do {
        if (!SSL_handle_events(c->ssl))
            die("a client cannot handle events");
    } while (c->qhead != NULL);
}

/* Has the server been sent anything it has not taken in? */
static int server_has_input(void)
{
    return BIO_pending(srv) > 0;
}

/* ---- handshakes ---- */

static void client_step(CLIENT *c)
{
    int ret, err;

    client_events(c);
    if (c->done)
        return;
    ret = SSL_do_handshake(c->ssl);
    if (ret == 1) {
        c->done = 1;
    } else {
        err = SSL_get_error(c->ssl, ret);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
            die("a client's handshake failed");
    }
    client_events(c);
}

/* The server's turn: handle events, accept what is new, see what is done. */
static void server_service(size_t lo)
{
    SSL *conn;
    size_t i;
    int ret, err;

    server_events();
    while ((conn = SSL_accept_connection(listener,
                                         SSL_ACCEPT_CONNECTION_NO_BLOCK))
           != NULL) {
        if (num_accepted == tab_n)
            die("a connection nobody asked for");
        /* Events are handled for all connections at once, at the listener. */
        if (!SSL_set_default_stream_mode(conn, SSL_DEFAULT_STREAM_MODE_NONE)
            || !set_explicit_events(conn))
            die("cannot set up a connection");
        stab[num_accepted++] = conn;
    }
    for (i = lo; i < num_accepted; i++) {
        if (sdone[i])
            continue;
        ret = SSL_do_handshake(stab[i]);
        if (ret == 1) {
            sdone[i] = 1;
            srv_done++;
            continue;
        }
        err = SSL_get_error(stab[i], ret);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
            die("the server's handshake failed");
    }
}

/*
 * Clients [lo, hi) handshake to completion and both sides get to see the
 * other's last word. The server has the connections of [0, lo) already and
 * takes those of the wave in the order it accepts them. Returns the time
 * spent in the server's calls.
 */
static uint64_t run_wave(unsigned int lo, unsigned int hi)
{
    unsigned int i, left = hi - lo, rounds = 0, quiet = 0;
    size_t target = srv_done + (hi - lo);
    uint64_t t0, acc = 0, before;

    if (num_accepted != lo)
        die("the server has not accepted all connections of the last wave");
    for (i = lo; i < hi; i++)
        ctab[i] = client_new(i);

    /* Twice quiet: nothing more is to come without a timer. */
    while (left > 0 || srv_done < target || quiet < 2) {
        if (++rounds > WAVE_ROUNDS)
            die("the handshakes do not complete");
        left = 0;
        for (i = lo; i < hi; i++) {
            client_step(ctab[i]);
            if (!ctab[i]->done)
                left++;
        }
        quiet = server_has_input() ? 0 : quiet + 1;
        before = drained;
        t0 = now_ns();
        server_service(lo);
        acc += now_ns() - t0;
        drain_net();
        if (drained != before)
            quiet = 0;
    }
    return acc;
}

/* Clients [0, e) connect, a wave at a time. */
static void establish(size_t e)
{
    unsigned int lo, hi;

    for (lo = 0; lo < e; lo = hi) {
        hi = e - lo > WAVE ? lo + WAVE : (unsigned int)e;
        run_wave(lo, hi);
    }
}

static void mode_hs(size_t c, size_t e, size_t w)
{
    uint64_t acc = 0, tfree = 0, t0, start = now_ns();
    size_t done = 0, n = e + c;
    unsigned int i;

    /* The connections that stay */
    establish(e);
    while (done < w) {
        acc += run_wave((unsigned int)e, (unsigned int)n);
        /* The clients go without a word, then the server's connections. */
        for (i = (unsigned int)e; i < n; i++) {
            client_free(ctab[i]);
            ctab[i] = NULL;
        }
        t0 = now_ns();
        for (i = (unsigned int)e; i < n; i++) {
            SSL_free(stab[i]);
            stab[i] = NULL;
            sdone[i] = 0;
        }
        tfree += now_ns() - t0;
        num_accepted = e;
        done += c;
        if (e > 0 && now_ns() - start > IDLE_NS)
            die("the idle connections are about to time out, use a smaller"
                " -e or -n");
    }
    report_start("hs C=%zu E=%zu", c, e);
    report("handshakes", 0, (double)done);
    report("server_us_per_hs", 1, us(acc) / (double)done);
    report("hs_per_sec", 0, (double)done * 1e9 / (double)acc);
    report("free_us", 2, us(tfree) / (double)done);
    report_end();
}

/* ---- established connections ---- */

/*
 * Every client opens a stream and writes to it, and the server accepts the
 * stream on each of its connections.
 */
static void open_streams(size_t e, const unsigned char *payload)
{
    unsigned char buf[PAYLOAD];
    size_t i, have = 0, rounds = 0;

    for (i = 0; i < e; i++) {
        CLIENT *c = ctab[i];

        c->stream = SSL_new_stream(c->ssl, SSL_STREAM_FLAG_NO_BLOCK);
        if (c->stream == NULL
            || SSL_write(c->stream, payload, PAYLOAD) != PAYLOAD)
            die("a client cannot open a stream");
        client_events(c);
    }
    while (have < e) {
        if (++rounds > WAVE_ROUNDS)
            die("the server does not get the clients' streams");
        server_events();
        for (i = 0; i < e; i++) {
            if (sstream[i] != NULL)
                continue;
            sstream[i] = SSL_accept_stream(stab[i],
                                           SSL_ACCEPT_STREAM_NO_BLOCK);
            if (sstream[i] == NULL)
                continue;
            if (SSL_read(sstream[i], buf, sizeof(buf)) != PAYLOAD)
                die("the server cannot read from a stream");
            have++;
        }
        drain_net();
        for (i = 0; i < e; i++)
            client_events(ctab[i]);
    }
    ERR_clear_error();
}

static void mode_est(size_t e, size_t r)
{
    unsigned char payload[PAYLOAD], buf[DGRAM_MAX];
    unsigned char *have = zalloc(e, 1);
    uint64_t acc = 0, t0;
    size_t i, round, left, got = 0, miss = 0;
    int tries;

    memset(payload, 0x5a, sizeof(payload));
    establish(e);
    open_streams(e, payload);

    for (round = 0; round < r + WARM_ROUNDS; round++) {
        int timed = round >= WARM_ROUNDS;

        for (i = 0; i < e; i++) {
            if (SSL_write(ctab[i]->stream, payload, PAYLOAD) != PAYLOAD)
                die("a client cannot write");
            client_events(ctab[i]);
            have[i] = 0;
        }
        left = e;
        /* All the datagrams have arrived: one pass ought to do. */
        t0 = now_ns();
        for (tries = 0; tries < 4 && left > 0; tries++) {
            server_events();
            for (i = 0; i < e; i++) {
                if (have[i]
                    || SSL_read(sstream[i], buf, sizeof(buf)) != PAYLOAD)
                    continue;
                have[i] = 1;
                left--;
            }
        }
        if (timed) {
            acc += now_ns() - t0;
            got += e - left;
            miss += left;
        }
        /* The server's acknowledgements, while it costs nothing */
        drain_net();
        for (i = 0; i < e; i++)
            client_events(ctab[i]);
        ERR_clear_error();
    }
    report_start("est E=%zu", e);
    report("records", 0, (double)got);
    report("miss", 0, (double)miss);
    report("server_us_per_record", 3, us(acc) / (double)(got + miss));
    report_end();
    free(have);
}

/* ---- streams ---- */

/*
 * The client opens streams until |s| are open or |n| were opened in all,
 * with a request on each that ends the client's side of it. Returns the
 * number of streams it opened.
 */
static size_t client_open(CLIENT *c, size_t s, size_t n,
                          const unsigned char *payload)
{
    size_t opened = 0;

    while (c->num_open < s && c->opened < n) {
        SSL *st = SSL_new_stream(c->ssl, SSL_STREAM_FLAG_NO_BLOCK);

        /* The server has not allowed more streams yet. */
        if (st == NULL)
            break;
        if (SSL_write(st, payload, PAYLOAD) != PAYLOAD
            || !SSL_stream_conclude(st, 0))
            die("a client cannot write a request");
        c->open[c->num_open++] = st;
        c->opened++;
        opened++;
    }
    ERR_clear_error();
    return opened;
}

/* The client reads the responses that are there. Returns their number. */
static size_t client_responses(CLIENT *c)
{
    unsigned char buf[PAYLOAD];
    size_t i = 0, got = 0;

    while (i < c->num_open) {
        if (SSL_read(c->open[i], buf, sizeof(buf)) != PAYLOAD) {
            i++;
            continue;
        }
        SSL_free(c->open[i]);
        c->open[i] = c->open[--c->num_open];
        got++;
    }
    ERR_clear_error();
    return got;
}

/*
 * The server serves the requests that have arrived on a connection: for
 * each, it accepts the stream, reads the request, writes the response, ends
 * its side of the stream and frees it. Returns their number.
 */
static size_t server_requests(SSL *conn, const unsigned char *payload)
{
    unsigned char buf[PAYLOAD];
    size_t served = 0;
    SSL *st;

    while ((st = SSL_accept_stream(conn, SSL_ACCEPT_STREAM_NO_BLOCK))
           != NULL) {
        if (SSL_read(st, buf, sizeof(buf)) != PAYLOAD
            || SSL_write(st, payload, PAYLOAD) != PAYLOAD
            || !SSL_stream_conclude(st, 0))
            die("the server cannot serve a request");
        SSL_free(st);
        served++;
    }
    return served;
}

static void mode_streams(size_t e, size_t s, size_t n)
{
    unsigned char payload[PAYLOAD];
    uint64_t acc = 0, t0;
    uint64_t moved_ns = now_ns();
    size_t i, served = 0, answered = 0, total = e * n;

    memset(payload, 0x5a, sizeof(payload));
    establish(e);

    while (answered < total) {
        size_t moved = 0;

        /* The clients take their responses and make new requests. */
        for (i = 0; i < e; i++) {
            CLIENT *c = ctab[i];
            size_t got;

            client_events(c);
            got = client_responses(c);
            answered += got;
            moved += got + client_open(c, s, n, payload);
            client_events(c);
        }

        t0 = now_ns();
        server_events();
        for (i = 0; i < e; i++)
            served += server_requests(stab[i], payload);
        /* The responses go out. */
        server_events();
        acc += now_ns() - t0;
        ERR_clear_error();
        drain_net();

        if (moved > 0)
            moved_ns = now_ns();
        else if (now_ns() - moved_ns > STALL_NS)
            die("the streams do not complete");
    }
    if (served != total)
        die("the server has not served every request once");
    report_start("streams E=%zu S=%zu", e, s);
    report("streams", 0, (double)served);
    report("server_us_per_stream", 3, us(acc) / (double)served);
    report("streams_per_sec", 0, (double)served * 1e9 / (double)acc);
    report_end();
}

/* ---- sending ---- */

static void mode_send(size_t e, size_t mib, size_t wkib)
{
    static unsigned char buf[CHUNK];
    unsigned char payload[PAYLOAD], *data = zalloc(wkib, 1024);
    uint64_t *sent = zalloc(e, sizeof(*sent));
    uint64_t acc = 0, t0, total = (uint64_t)mib << 20, got = 0, dgrams;
    uint64_t moved_ns = now_ns();
    size_t i;

    memset(payload, 0x5a, sizeof(payload));
    memset(data, 0xa5, wkib * 1024);
    establish(e);
    open_streams(e, payload);
    /* A write takes what the stream has room for. */
    for (i = 0; i < e; i++)
        SSL_set_mode(sstream[i], SSL_MODE_ENABLE_PARTIAL_WRITE
                                 | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    drain_net();
    dgrams = drained;

    while (got < total * e) {
        uint64_t moved = 0;

        /* The server writes to every stream once and sends. */
        t0 = now_ns();
        for (i = 0; i < e; i++) {
            size_t len = wkib * 1024, written = 0;

            if (total - sent[i] < len)
                len = (size_t)(total - sent[i]);
            if (len > 0 && SSL_write_ex(sstream[i], data, len, &written)) {
                sent[i] += written;
                moved += written;
            }
        }
        server_events();
        acc += now_ns() - t0;
        ERR_clear_error();
        drain_net();

        /* The clients read it and acknowledge. */
        for (i = 0; i < e; i++) {
            CLIENT *c = ctab[i];
            size_t n;

            client_events(c);
            while (SSL_read_ex(c->stream, buf, sizeof(buf), &n)) {
                got += n;
                moved += n;
            }
            client_events(c);
        }
        ERR_clear_error();

        if (moved > 0)
            moved_ns = now_ns();
        else if (now_ns() - moved_ns > STALL_NS)
            die("the data does not arrive");
    }
    /* The last acknowledgements */
    t0 = now_ns();
    server_events();
    acc += now_ns() - t0;
    drain_net();
    dgrams = drained - dgrams;

    report_start("send E=%zu W=%zu", e, wkib);
    report("mbytes", 1, (double)got / (1024.0 * 1024.0));
    report("dgrams", 0, (double)dgrams);
    report("server_us_per_dgram", 3, us(acc) / (double)dgrams);
    report("mbytes_per_sec", 1,
           (double)got / (1024.0 * 1024.0) * 1e9 / (double)acc);
    report_end();
    free(sent);
    free(data);
}

/* ---- command line ---- */

static void usage(void)
{
    size_t i;

    fprintf(stderr,
            "Usage: %s [-t] [-f field] [-V] [-m mode] [-c conns] [-e idle]\n"
            "       [-s streams] [-n count] [-w kib]" PIN_USAGE_OPT
            " certsdir\n"
            "-t - terse output: the bare value of one field\n"
            "-f - the field that -t prints, one of the mode's fields below\n"
            "-V - print version information and exit\n"
            "-m - what to measure: hs, est (default), streams or send\n"
            "-c - connections: in flight at a time (hs), established (est,\n"
            "     streams, send)\n"
            "-e - established connections that stay idle (hs)\n"
            "-s - streams open at a time on a connection (streams)\n"
            "-n - handshakes in all (hs), records per connection (est),\n"
            "     streams per connection (streams), MiB per connection (send)\n"
            "-w - KiB the server writes to a stream at a time (send)\n"
            PIN_USAGE_DESC
            "certsdir - directory with " CERT_FILE " and\n"
            "           " KEY_FILE "\n"
            "\nThe options a mode takes, with their defaults, and its fields:\n",
            prog);
    for (i = 0; i < ARRAY_SIZE(modes); i++) {
        const char *opts = modes[i].opts;

        fprintf(stderr, "  %-7s", modes[i].name);
        if (strchr(opts, 'c') != NULL)
            fprintf(stderr, " -c %zu", modes[i].conns);
        if (strchr(opts, 'e') != NULL)
            fprintf(stderr, " -e %zu", modes[i].idle);
        if (strchr(opts, 's') != NULL)
            fprintf(stderr, " -s %zu", modes[i].streams);
        if (strchr(opts, 'n') != NULL)
            fprintf(stderr, " -n %zu", modes[i].count);
        if (strchr(opts, 'w') != NULL)
            fprintf(stderr, " -w %zu", modes[i].write);
        fprintf(stderr, " -f %s\n          of: %s\n", modes[i].field,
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
    const char *mode_arg = NULL, *certsdir;
    /* mode options that were given, for checking them against the mode */
    char given[8] = "";
    size_t num_given = 0, conns = 0, idle = 0, streams = 0, count = 0;
    size_t wkib = 0, i;
    int pin = -1;
    int opt, ok = 1;

    prog = basename(argv[0]);

    while ((opt = getopt(argc, argv, "tf:Vm:c:e:s:n:w:" PIN_GETOPT)) != -1) {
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
        case 'm':
            mode_arg = optarg;
            break;
        case 'c':
            ok = parse_num(optarg, 1, MAX_PEERS, &conns);
            break;
        case 'e':
            ok = parse_num(optarg, 0, MAX_PEERS, &idle);
            break;
        case 's':
            ok = parse_num(optarg, 1, MAX_OPEN_STREAMS, &streams);
            break;
        case 'n':
            ok = parse_num(optarg, 1, (size_t)1 << 30, &count);
            break;
        case 'w':
            ok = parse_num(optarg, 1, 1024, &wkib);
            break;
#ifdef __linux__
        case 'C': {
            char *end;

            pin = (int)strtol(optarg, &end, 10);
            ok = end != optarg && *end == '\0' && pin >= 0;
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
        if (strchr("cesnw", opt) != NULL && strchr(given, opt) == NULL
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
    if (strchr(given, 'e') == NULL)
        idle = modes[mode].idle;
    if (strchr(given, 's') == NULL)
        streams = modes[mode].streams;
    if (strchr(given, 'n') == NULL)
        count = modes[mode].count;
    if (strchr(given, 'w') == NULL)
        wkib = modes[mode].write;

    if (argv[optind] == NULL) {
        fprintf(stderr, "%s: certsdir is missing\n", prog);
        usage();
        return EXIT_FAILURE;
    }
    certsdir = argv[optind++];
    if (argv[optind] != NULL) {
        usage();
        return EXIT_FAILURE;
    }
    if (idle + conns > MAX_PEERS) {
        fprintf(stderr, "%s: more than %u connections\n", prog, MAX_PEERS);
        return EXIT_FAILURE;
    }

    clock_init();
    pin_self(pin);

    switch (mode) {
    case MODE_HS:
        setup(certsdir, idle + conns, conns > WAVE ? conns : WAVE);
        mode_hs(conns, idle, count);
        break;
    case MODE_EST:
        setup(certsdir, conns, WAVE);
        mode_est(conns, count);
        break;
    case MODE_STREAMS:
        setup(certsdir, conns, WAVE);
        mode_streams(conns, streams, count);
        break;
    case MODE_SEND:
        setup(certsdir, conns, WAVE);
        mode_send(conns, count, wkib);
        break;
    default:
        return EXIT_FAILURE;
    }

    teardown();
    return EXIT_SUCCESS;
}
