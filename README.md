# OpenSSL performance testing tools

This directory holds tools for carrying out performance tests on OpenSSL.

The various performance test applications are held within this directory, and
various helper files are held in perflib.

The performance test applications are intended to be linked against a supported
OpenSSL version, e.g. 3.1, 3.0, 1.1.1 - which is the version of OpenSSL that
is to be tested. Typically we would expect the apps to be built multiple times
(once for each target OpenSSL version to be tested).

## Build

To build the tests we assume that the target OpenSSL has already been built.

```sh
cmake -S . -B <OUTPUT PATH> -DOPENSSL_ROOT_DIR=<OPENSSL_ROOT_DIR>
cmake --build <OUTPUT PATH> --config Release
```

## Run

The performance testing apps must be run ensuring that `libcrypto.so` and
`libssl.so` are on the library path.

For example:

```sh
LD_LIBRARY_PATH=<PATH TO OPENSSL LIB> ./randbytes 10
```

Each performance testing app will take different parameters. They are described
individually below. All performance testing apps take the `--terse` option
which has the affect of just printing bare performance numbers without any
labels.

## randbytes

The randbytes test does 10000 calls of the [RAND_bytes()](https://docs.openssl.org/master/man3/RAND_bytes/) function divided
evenly among multiple threads. The number of threads to use is provided as
an argument and the test reports the average time take to execute a block of
1000 [RAND_bytes()](https://docs.openssl.org/master/man3/RAND_bytes/) calls.

## handshake

Performs a combined in-memory client and server handshake. In total 100000
handshakes are performed divided evenly among each thread. It take 2 optional
and two required arguments:

```
handshake [-t] [-s] <certsdir> <threadcount>
-t - produce terse output
-s - create an ssl_ctx per connection, rather than a single thread-shared ctx
-p - use ossl_lib_ctx per thread
-P - use ossl_lib_ctx pool (can be combined with -s. If sharing is enabled, ssl_ctx
     is shared within single thread)
-o - set ossl_lib_ctx pool size (use only with -P)
-l - use ssl_ctx pool
certsdir - Directory where the test can locate servercert.pem and serverkey.pem
threadcount - Number of concurrent threads to run in test
```

The output is two values: the average time taken for a single handshake in us,
and the average number of simultaneous handshakes per second performed over the
course of the test.

Note: Note on OpenSSL earlier than 3.6 you might hit the thread key local storage
limit with higher number of threads.

## sslnew

The `sslnew` test repeatedly constructs a new SSL object and associates it with a
newly constructed read BIO and a newly constructed write BIO, and finally frees
them again. It does 100000 repetitions divided evenly among each thread.
The number of threads to use is provided as an argument and the test
reports the average time taken to execute a block of 1000 construction/free
calls.

## newrawkey

The `newrawkey` test repeatedly calls the [EVP_PKEY_new_raw_public_key_ex()](https://docs.openssl.org/master/man3/EVP_PKEY_new/)
function. It does 100000 repetitions divided evenly among each thread. The
number of threads to use is provided as an argument and the test reports the
average time take to execute a block of 1000 [EVP_PKEY_new_raw_public_key_ex()](https://docs.openssl.org/master/man3/EVP_PKEY_new/)
calls.

Note that this test does not support OpenSSL 1.1.1.

## rsasign

The `rsasign` test repeatedly calls the [EVP_PKEY_sign_init()/EVP_PKEY_sign()](https://docs.openssl.org/master/man3/EVP_PKEY_sign/)
functions, using a 512 bit RSA key. It does 100000 repetitions divided evenly
among each thread. The number of threads to use is provided as an argument and
the test reports the average time take to execute a block of 1000
[EVP_PKEY_sign_init()/EVP_PKEY_sign()](https://docs.openssl.org/master/man3/EVP_PKEY_sign/) calls.

## x509storeissuer

Runs the function call [X509_STORE_CTX_get1_issuer()](https://docs.openssl.org/master/man3/X509_STORE_set_verify_cb_func/) repeatedly in a loop (which
is used in certificate chain building as part of a verify operation). The test
assumes that the default certificates directly exists but is empty. For a
default configuration this is "/usr/local/ssl/certs". The test takes the number
of threads to use as an argument and the test reports the average time take to
execute a block of 1000 [X509_STORE_CTX_get1_issuer()](https://docs.openssl.org/master/man3/X509_STORE_set_verify_cb_func/) calls.

## x509storeadd

The `x509storeadd` test repeatedly fills a fresh
[X509_STORE](https://docs.openssl.org/master/man3/X509_STORE_new/)
with a mix of programmatically generated certificates and CRLs using
[X509_STORE_add_cert()/X509_STORE_add_crl()](https://docs.openssl.org/master/man3/X509_STORE_add_cert/). The
store keys objects by their subject/issuer name into a hash table, so
the cost of an add depends on how the names distribute over the
buckets. Two workloads are supported:

* `spread` (default) - every object carries a distinct name and lands in a
  bucket of its own, with randomised insertion order. This is the O(1)
  common case.
* `bucket` - every object carries the same name, so all of them collide into
  a single bucket whose growth dominates the add cost. This is the
  pathological case (e.g. many cross-signed certs sharing one subject).

```
x509storeadd [-t] [-V] [-m mode] [-n sizes] [-d datfile] [-l label]
-t - produce terse output
-V - print version information and exit
-m - name distribution: spread (default), bucket or both
-n - comma-separated list of store sizes to sweep
     (default 128,512,2048,8192,16384,32768)
-d - write gnuplot data file
-l - build label recorded in the data file header
```

The test is single-threaded and sweeps over the store sizes. For each size N
it fills a fresh store with N objects, repeating until enough time has been
accumulated for a reliable measurement; only the add loop is timed (store
creation/free is excluded). It reports the best time per add call in ns over
5 trials, one line per size and mode.

With `-d` the results are also written to a gnuplot data file (columns:
N spread bucket, with NaN for a mode that was not measured; use `-m both`
to fill all columns).

```sh
./x509storeadd -m both -d baseline.dat -l baseline   # baseline build
./x509storeadd -m both -d patched.dat  -l patched    # patched build
```

This test is not wired into the cmake `run` target -- run it on demand.

## providerdoall

The `providerdoall` test repeatedly calls the [OSSL_PROVIDER_do_all()](https://docs.openssl.org/master/man3/OSSL_PROVIDER) function.
It does 100000 repetitions divided evenly among each thread. The number of
threads to use is provided as an argument and the test reports the average time
take to execute a block of 1000 [OSSL_PROVIDER_do_all()](https://docs.openssl.org/master/man3/OSSL_PROVIDER) calls.

## rwlocks

The `rwlocks` test creates the command line specified number of threads, splitting
them evenly between read and write functions (though this is adjustable via the
LOCK_WRITERS environment variable).  Threads then iteratively acquire a shared
rwlock to read or update some shared data.  The number of read and write
lock/unlock pairs are reported as a performance measurement

## pkeyread

The `pkeyread` test repeatedly calls the [PEM_read_bio_PrivateKey()](https://docs.openssl.org/master/man3/PEM_read_bio_PrivateKey/) function on a
memory BIO with a private key of desired type, when it is running in pem mode
(-f pem).  If test is running in der mode (-f der) it calls to
[d2i_PrivateKey_ex()](https://docs.openssl.org/master/man3/d2i_PrivateKey/) function to repeatedly read private key of desired type.
It does 10000 repetitions divided evenly among each thread. The number of
threads to use is provided by option `-t`. The test reports average time per
call. Use option `-k` to select key type for benchmark.  The list of keys for
testing is as follows: dh, dhx, dsa, ec, rsa, xkey.  To run benchmark for all
keys and formats using 4 threads run pkeyread as follows:

```sh
./pkeyread -f all -k all -t 4
```

## evp_setpeer

The `evp_setpeer` test repeatedly calls the [EVP_PKEY_derive_set_peer()](https://docs.openssl.org/master/man3/EVP_PKEY_derive/) function
on a memory BIO with a private key of desired type.  It does 10000
repetitions divided evenly among each thread. The last argument will be the
number of threads run. The test reports average time per call. Use option `-k`
to select key type for benchmark.  The list of keys for testing is as follows:
dh, ec256, ec521, x25519.  To run benchmark for all keys using 4 threads, run
evp_setpeer as follows:

```sh
./evp_setpeer -k all -t 4
```

## writeread

Performs an in-memory client and server handshake and measures the average
time taken for a single sequence of calling [SSL_write_ex()](https://docs.openssl.org/master/man3/SSL_write/) on the client and
[SSL_write_ex()](https://docs.openssl.org/master/man3/SSL_write/) on the server.  In total 1000000 writes and reads are performed
divided evenly among each thread. It takes 5 optional and 2 required arguments:

```
writeread [-t] [-s] [-d] [-b size] [-v version] <certsdir> <threadcount>
-t - produce terse output.
-s - create an ssl_ctx per connection, rather than a single thread-shared ctx.
-d - use DTLS as connection method.
-b - size of buffer to write and read, default is 1024 bytes.
-v - pin the protocol version to 1.2 or 1.3 (applies to TLS, or DTLS with -d).
     By default the library negotiates the highest version it supports, so
     pin the version when results must stay comparable across OpenSSL branches
     (e.g. DTLS 1.3 exists only in 4.1 and later).
certsdir - directory where the test can locate servercert.pem and serverkey.pem.
threadcount - number of concurrent threads to run in test.
```

## dtls_listener

The `dtls_listener` test measures what a DTLS server that is built on a
listener costs: [SSL_new_listener()](https://docs.openssl.org/master/man3/SSL_new_listener/)
on a DTLS method, `SSL_accept_connection()` and the connections it hands out.

### Why the listener has a test of its own

A DTLS server has one UDP socket for all its peers. The listener owns that
socket and does for DTLS what the kernel does for TCP: it matches every
datagram that arrives to a connection by its source address, it starts a new
connection for a ClientHello from an address it does not know, and it has the
peer confirm that address (with a HelloVerifyRequest in DTLS 1.2, a
HelloRetryRequest in DTLS 1.3) before the handshake goes on. Until a handshake
is complete the listener keeps a *pending connection* for the peer.

A source address is easy to forge in UDP, so anyone can make a server keep
pending connections for peers that will never answer. This test calls them
*half-open peers*. The listener limits their number
(`SSL_VALUE_DTLS_LISTENER_MAX_PENDING_CONNS`) and drops them after a timeout
(`SSL_VALUE_DTLS_LISTENER_PENDING_TIMEOUT`), but as long as they are there
they are state the listener has to look after, and every connection of the
listener shares the socket and the listener's lock with them. So the test asks
more than how fast a handshake is:

* What does a hello from an unknown peer cost the server, and what does it
  cost once the limit is reached and the hello has to be refused?
* Do a handshake with an honest client and a record on an established
  connection get slower while many half-open peers are pending?
* For how long is the listener busy when many of them time out, or are due
  for a retransmission, at the same moment, and does it hold up other threads
  meanwhile?
* Does the server get faster when more threads read from the connections of
  one listener?

### How it measures

* There is no real network. An in-memory datagram pair stands in for it: the
  listener owns one end, the test owns the other, where it can send a datagram
  from any source address and where it hands the listener's replies to the
  client they are addressed to. The figures are therefore the cost of the
  library alone, without the kernel, and they repeat well. It is also how the
  half-open peers are made: one recorded ClientHello is sent again from as
  many source addresses as are wanted.
* The clients are real DTLS clients in the same process, but the clock runs
  only inside the calls a server makes: to the listener and to the connections
  it got from it. What the clients cost is in no figure.
* The test has a nanosecond clock of its own, as many of the timed calls take
  less than a microsecond.
* An ECDSA certificate and an X25519 key exchange keep the share of the
  cryptography in a handshake small, so that what the listener does shows.

The figures are there to be compared: the same mode without half-open peers
and with many, on one thread and on four, with DTLS 1.2 and 1.3, with one
revision of OpenSSL and the next.

It is built only for an OpenSSL that has DTLS listeners (4.2 and later).

### Options

```
dtls_listener [-t] [-f field] [-V] [-v version] [-m mode] [-c conns]
              [-p pending] [-n count] [-i] [-a] [-C cpus] <certsdir>
              [threadcount]
-t - produce terse output: the bare value of one field.
-f - the field that -t prints, one of those the mode reports (see below).
-V - print version information and exit.
-v - DTLS version, 1.2 or 1.3 (default 1.3).
-m - what to measure: pend, expire, rtx, hs, est (default) or mt.
-c - connections: in flight at a time (hs), established (est, mt).
-p - half-open peers pending at the listener.
-n - handshakes in all (hs), records per connection (est, mt).
-i - the server runs after every datagram from a client, not after one from
     each of them (hs, est).
-a - call SSL_accept_connection() before every read (est).
-C - main[,probe]: pin the main thread to a CPU, and the probe thread of
     expire and rtx to another (default: the next one). Linux only.
certsdir - directory where the test can locate server-ecdsa-cert.pem and
           server-ecdsa-key.pem (test/certs of OpenSSL).
threadcount - number of server threads, for mode mt only (default 1).
```

A mode takes only the options that are listed for it below.

### Modes

Each mode answers one question. In the modes `pend`, `expire` and `rtx` a
"listener call" is `SSL_accept_connection()` that does not block and has no
connection to return: it is how an application lets the listener do its work.

#### pend: a flood of hellos from unknown peers

*What does a datagram of a ClientHello flood cost the server, while there is
room for the peer and when there is none?*

Options: `-p 256`.

The limit on pending connections is set to `-p`, and `-p` hellos arrive from
as many addresses, which fills the table. With the table full, three kinds of
listener call are timed, many times each.

* `fill_us_per_hello`: a call that takes in a hello from a new peer, on
  average while the table fills. The listener makes a pending connection and
  answers with its HelloVerifyRequest or HelloRetryRequest. It is what an
  unknown peer can make the server spend per datagram while there is room.
* `idle_tick_us_med`, `idle_tick_us_mean`: a call when no datagram has
  arrived. It is what every call pays for the pending peers being there, and
  the base line for the next two. If it grows with `-p`, pending peers slow
  down all that the server does.
* `rehello_us_med`, `rehello_us_mean`: a call that takes in the same
  ClientHello datagram once more from a peer that is already pending. The
  listener has to find the peer and must not start a second connection. What
  it takes more than an idle call is the cost of the duplicate.
* `overcap_us_med`, `overcap_us_mean`: a call that takes in a hello from a
  new peer while the table is full. The hello is refused: no connection, no
  reply. Once the limit is reached this is all a flood costs per datagram, so
  it ought to stay close to an idle call.

The median is the typical call; a mean well above it tells of some calls that
took much longer.

#### expire: many half-open peers time out at once

*For how long is the listener busy when it drops many pending connections in
one go, and whom does it hold up?*

Options: `-p 256`.

The peers of a flood were all made within a moment, so they also pass the
timeout within a moment, and the listener drops them all in the next call. The
test makes `-p` half-open peers, lets them time out and times that one call.
Meanwhile a second thread, the probe, calls
`SSL_get_accept_connection_queue_len()` in a loop: a call with next to nothing
to do, but one that needs the listener's lock, like any other thread of an
application that uses the listener.

* `tick_us`: the one call that drops them all. It is the pause that the
  thread which accepts connections sees.
* `us_per_conn`: `tick_us` over `-p`, the cost of dropping one pending
  connection.
* `probe_max_wait_us`: the longest of the probe's calls that began during the
  timed call. It is how long another thread was kept out of the listener. A
  value near `tick_us` says that the listener held its lock for all of the
  clean-up.
* `probe_calls`, `probe_mean_us`: how many calls the probe began during the
  timed call, and how long they took on average. Many short calls say that
  the probe got in between; a few long ones that it waited. With
  `probe_calls=0` the probe did not get to run during the call at all, for
  want of a free CPU for instance, and the `probe_` fields tell nothing.
* `next_first_us`, `next_med_us`: the listener call right after the timed
  one, and the median of the 2000 that follow. They show whether the listener
  is at once as cheap as one with an empty table, or whether work was left
  over.

#### rtx: many retransmissions fall due at once

*The same as `expire`, for the listener's retransmission timers.*

Options: `-p 256`.

A DTLS server that gets no answer sends its last flight again. A DTLS 1.3
listener does so with its HelloRetryRequest, one second after it was sent.
After a flood the timers of all the half-open peers fall due together, and one
listener call has that many datagrams to send. The test makes `-p` half-open
peers, waits for the second to pass and times that one call, with the probe
running as in `expire`.

* `fill_ms`: how long it took to make the peers. It has to stay well under a
  second, or the first timers fire before the last peer exists; above 0.9 s
  the test gives up and asks for a smaller `-p`.
* `tick_us`: the one call that retransmits for all of them.
* `retransmits`: the datagrams the listener sent in that call, which ought to
  be `-p`.
* `us_per_rtx`: `tick_us` over `retransmits`.
* `probe_max_wait_us`, `probe_calls`, `probe_mean_us`, `next_first_us`,
  `next_med_us`: as for `expire`.

A DTLS 1.2 listener does not retransmit its HelloVerifyRequest. With `-v 1.2`
nothing is due, `retransmits` is 0 and `tick_us` is a listener call like any
other; it is of use only next to the figures of DTLS 1.3.

#### hs: full handshakes

*How much of the server's time does a handshake through the listener take,
and does an honest client pay for the half-open peers?*

Options: `-c 16 -p 0 -n 1024 [-i]`.

`-p` half-open peers are made first and stay pending. Then `-n` clients do a
complete handshake each, `-c` of them at a time: the exchange that confirms
the address, then the handshake proper with the server's certificate. The
clock runs in `SSL_accept_connection()` and in `SSL_do_handshake()` of the
connections it returns.

* `handshakes`: the handshakes that were done, `-n` rounded up to a multiple
  of `-c`.
* `server_us_per_hs`: the server's time for one handshake.
* `hs_per_sec`: the same as a rate, the handshakes that one CPU of a server
  could do in a second. It is not a rate over the time the test ran.
* `free_us`: `SSL_free()` of a server connection, which also takes it out of
  the listener.

Normally (`burst` in the output) all `-c` clients send before the server
runs, so it finds datagrams from many peers waiting, as a busy server does.
With `-i` (`trickle`) the server runs after every single datagram, as a server
with little to do: it makes more calls per handshake, and what a call costs
by itself shows.

Run it with `-p 0` and with a large `-p`: the difference is what the state
left by a flood costs a handshake that has nothing to do with it.

#### est: records on established connections

*What does it cost the server to receive one record, when all its connections
get their datagrams from one socket?*

Options: `-c 256 -p 0 -n 200 [-i] [-a]`.

With a listener, `SSL_read()` on one connection can find datagrams for other
connections on the socket and has to pass them on. The test establishes `-c`
connections and makes `-p` half-open peers. Then, `-n` times, every client
sends one record of 64 bytes and the server reads it with `SSL_read()`. The
clock runs in the server's reads only.

* `records`: the records the server read.
* `miss`: the records it did not get in four calls of `SSL_read()`. It ought
  to be 0; if it is not, failed reads are part of the next figure.
* `server_us_per_record`: the server's time to read one record.

Normally (`burst`) all clients send and then the server reads, so that the
first read finds `-c` datagrams on the socket. With `-i` (`trickle`) one
record is sent and read at a time. With `-a` (`+poll`) the server also calls
`SSL_accept_connection()` before every read, as a server with one thread does
that has to look for new connections in between: it shows what a listener
call adds to every record. With `-p` it shows whether the traffic of
established connections pays for half-open peers.

#### mt: records on established connections, several threads

*Does a server get faster when more threads read from the connections of one
listener?*

Options: `-c 1024 -p 0 -n 200`, and `threadcount`.

As `est`, on `threadcount` threads. Each thread owns an equal share of the
connections, and all of them share the listener and its socket. The clients'
records are encrypted before the clock starts, so the threads do nothing but
the server's part: they put their datagrams on the network and call
`SSL_read()`.

* `records`: the records read by all threads.
* `krecords_per_sec`: thousands of records per second, all threads together.
  Unlike the figure of `est` this is a rate over the time that passed, and
  putting the datagrams on the network is part of it.

Run it with 1, 2, 4 and more threads. A server that scales reads that many
times the records; a rate that stays where it was, or falls, says that the
threads wait for one another in the listener.

### Output

The output is one line: what was run, then `name=value` fields, for example

```
$ ./dtls_listener -m hs -c 256 -p 1024 -n 2048 /path/to/openssl/test/certs
hs 1.3 burst C=256 P=1024 handshakes=2048 server_us_per_hs=109.3 hs_per_sec=9148 free_us=4.75
$ ./dtls_listener -v 1.2 -m mt -c 1024 /path/to/openssl/test/certs 4
mt 1.2 E=1024 P=0 T=4 records=204800 krecords_per_sec=1174
```

With `-t` the output is one bare number, as with the other tools: it is what
a script takes, and what the nightly performance runs store, one value per
run. The number is the mode's main figure, unless `-f` names another of the
mode's fields.

| Mode | `-t` prints |
|------|-------------|
| `pend` | `fill_us_per_hello` |
| `expire` | `tick_us` |
| `rtx` | `tick_us` |
| `hs` | `server_us_per_hs` |
| `est` | `server_us_per_record` |
| `mt` | `krecords_per_sec` |

```
$ ./dtls_listener -t -m hs /path/to/openssl/test/certs
109.3
$ ./dtls_listener -t -f hs_per_sec -m hs /path/to/openssl/test/certs
9148
```

The modes `expire` and `rtx` time a single listener call, so their figures
vary from run to run more than the others; repeat them and pin the threads
with `-C` where that is possible.

### Examples

A figure tells most next to the one of a second run. In these, `$certs` is the
`test/certs` directory of OpenSSL; add `-v 1.2` to any of them for DTLS 1.2.

```
# What does a hello of a flood cost, and does the cost grow with the number
# of pending peers? Compare the lines field by field.
./dtls_listener -m pend -p 256 $certs
./dtls_listener -m pend -p 4096 $certs

# Does the handshake of an honest client pay for half-open peers?
# Compare server_us_per_hs.
./dtls_listener -m hs -p 0 $certs
./dtls_listener -m hs -p 4096 $certs

# Do records on established connections pay for them, and what does a
# listener call before every read add? Compare server_us_per_record.
./dtls_listener -m est -p 0 $certs
./dtls_listener -m est -p 4096 $certs
./dtls_listener -m est -a $certs

# Does the server get faster with more threads? Compare krecords_per_sec.
./dtls_listener -m mt $certs 1
./dtls_listener -m mt $certs 2
./dtls_listener -m mt $certs 4

# For how long is the listener busy when 4096 pending connections time out
# at once (tick_us), and how long is another thread kept waiting
# (probe_max_wait_us)? The same for 1024 retransmissions; rtx takes fewer
# peers, as they all have to be made within a second. On Linux, -C 2,3 puts
# the main thread on CPU 2 and the probe on CPU 3.
./dtls_listener -m expire -p 4096 -C 2,3 $certs
./dtls_listener -m rtx -p 1024 -C 2,3 $certs

# One number per run, for a script or the nightly runs: -t prints the main
# figure of the mode, and with -f another of its fields.
./dtls_listener -t -m pend $certs       # fill_us_per_hello
./dtls_listener -t -m expire $certs     # tick_us
./dtls_listener -t -m rtx $certs        # tick_us
./dtls_listener -t -m hs $certs         # server_us_per_hs
./dtls_listener -t -m est $certs        # server_us_per_record
./dtls_listener -t -m mt $certs 4       # krecords_per_sec
./dtls_listener -t -f hs_per_sec -m hs $certs
```

The `run` target of the build runs every mode with its default options, with
and without `-t`, for both DTLS versions, and `mt` once for every thread count
in `run_threads`.

## ssl_poll_perf

Tool to evaluate performance of QUIC client and server which both use
[SSL_poll](https://docs.openssl.org/master/man3/SSL_poll/)(3ossl). Application runs in
self-test mode by default. In self-test mode two threads are created, one for client the
other for server. Server and client can both accept/create simultaneous
connections. Each connection then can carry multiple unidirectional/bidirectional
streams. The streams handle HTTP/1.0 GET request/responses only.
Server always drains the incoming stream initiated by client.  It answers to
any GET request. The default reply is 200 OK with 12345 bytes of payload.
Client may request desired payload with URL as follows:

```
/any/path/to_8192whatever/foo_4096.txt
```

In which case the server will send response with 8kB http/1.0 body.
The URL parser attempts to find leftmost number, which denotes the number
of bytes client expects in response.

To run client in standalone mode use command as follows:
```
./ssl_poll_perf -m c -a 0 -c 10 -b 1 -u 0 http://your_server:port/desired_url
```
Command above runs http/0.9 client which creates 10 concurrent connections, each
connection uses 1 bi-directional stream to send URL-request to desired server.

Similarly one one can use command here to run standalone server:
```
./ssl_poll_perf -p 8080 -m s -a 0 servercert.pem serverkey.pem
```
Command above runs http/0.9 server at port 8080. You need to specify server's
certificate and key.

The test program supports options as follows:

```
-c - number of connections to create (default 10)
-b - number of bidirectional streams each connection creates (default 10)
-u - number of unidirectional streams each connection creates (default 10)
-s - the size of reply body, the maximum size is 100MB. The default size is 64.
-w - the size of request body, the maximum size is 100MB. The default size is 64.
-p - port number to use
-t - terse output
-m - mode {client|server} (option also accepts short variant 'c' or 's'), self-test mode when ommitted
-a - alpn {0|1} (0 = http/0.9, 1 = http/1.0), default is http/1.0
```

## evp_hash

Tool that computes hashes using the specified algorithm.
Runs for 5 seconds and prints the average execution time per hash.
Prints out the average time per hash computation.
Three modes of operation:
- deprecated: Use deprecated, legacy API's to do hash (e.g. SHA1_Init)
- evp_isolated: Use EVP API and don't allow shared data between threads
- evp_shared (default): Use EVP API and allow shared data between threads

```
Usage: evp_hash [-h] [-t] [-o operation] [-u update-times] [-a algorithm] thread-count
-h - print this help output
-t - terse output
-o operation - mode of operation. One of [deprecated, evp_isolated, evp_shared] (default: evp_shared)
-u update-times - times to update digest. 1 for one-shot (default: 1)
-a algorithm - One of: [SHA1, SHA224, SHA256, SHA384, SHA512] (default: SHA1)
thread-count - number of threads
```

```sh
evp_hash -u 10 -a SHA512 -o evp_isolated 15
```

## evp_fetch

Tool that measures the cost of [EVP_*_fetch()](https://docs.openssl.org/master/man3/EVP_MD_fetch/) calls.
Runs for 5 seconds and prints the average execution time per fetch.

By default it cycles over a built-in list of TYPE:ALGORITHM combinations. You can
limit the run to one combination using `-f TYPE:ALGORITHM` or by setting the
`EVP_FETCH_TYPE` environment variable.

```
Usage: evp_fetch [-t] [-f TYPE:ALGORITHM] [-V] [-q] [-F] threadcount
-t - terse output
-f - fetch only the specified algorithm
-q - include post-quantum algorithms (available with OpenSSL >= 3.5 and PQ enabled)
-V - print version information and exit
threadcount - number of threads
```

Environment variables:

```
EVP_FETCH_TYPE - if no -f option is provided, fetch only the specified TYPE:ALGORITHM
```
```sh
./evp_fetch 4
./evp_fetch -f CIPHER:AES-256-GCM 4
EVP_FETCH_TYPE=MD:SHA3-256 ./evp_fetch 4
./evp_fetch -q 4
```

## evp_cipher

Tool that encrypts random data using the specified algorithm.
Runs for 5 seconds and prints the average execution time per encryption.
Two modes of operation:
- evp_isolated: Use EVP API and don't allow shared data between threads
- evp_shared (default): Use EVP API and allow shared data between threads

```
Usage: evp_cipher [-h] [-t] [-o operation] [-u update-times] [-a algorithm] thread-count
-h - print this help output
-t - terse output
-o operation - mode of operation. One of [evp_isolated, evp_shared] (default: evp_shared)
-u update-times - times to update (default: 1)
-a algorithm - One of: [AES-128-CBC, AES-256-CBC] (default: AES-128-CBC)
thread-count - number of threads
```

```sh
evp_cipher -a AES-128-CBC -o evp_isolated 10
```

## evp_mac

Tool that computes an HMAC of random data using SHA-256 digest.
Runs for 5 seconds and prints the average execution time per computation.
Four modes of operation:
- evp_shared (default): Use EVP API and allow shared data between computations
- evp_isolated: Use EVP API and don't allow shared data between computations
- deprecated_shared: Use legacy API and allow shared data between computations
- deprecated_isolated: Use legacy API and don't allow shared data between computations

```
Usage: evp_mac [-h] [-t] [-o operation] [-u update-times] [-V] thread-count
-h - print this help output
-t - terse output
-o operation - mode of operation. One of [evp_isolated, evp_shared, deprecated_isolated, deprecated_shared] (default: evp_shared)
-u update-times - times to update (default: 1)
-V - print version information and exit
thread-count - number of threads
```

```sh
evp_mac -o evp_shared 10
```

## evp_kdf

This CLI tool derives keys from random data with SHA-256 digest.
Runs for 5 seconds and prints the average execution time per computation.

Four modes of operation:
- evp_shared (default): Use EVP API and allow shared data between computations
- evp_isolated: Use EVP API and don't allow shared data between computations
- deprecated_shared: Use legacy API and allow shared data between computations
- deprecated_isolated: Use legacy API and don't allow shared data between computations

```
Usage: evp_kdf [-h] [-t] [-o operation] [-V] thread-count
-h - print this help output
-t - terse output
-o operation - mode of operation. One of [evp_isolated, evp_shared, deprecated_isolated, deprecated_shared] (default: evp_shared)
-V - print version information and exit
thread-count - number of threads
```

```sh
./evp_kdf -o evp_shared 10
```

## evp_rand

This CLI tool generates random data with HASH-DRGB.
Runs for 5 seconds and prints the average execution time per computation.

Two modes of operation:
- evp_shared (default): Use EVP API and allow shared data between computations
- evp_isolated: Use EVP API and don't allow shared data between computations

```
Usage: evp_rand [-h] [-t] [-o operation] [-V] thread-count
-h - print this help output
-t - terse output
-o operation - mode of operation. One of [evp_isolated, evp_shared] (default: evp_shared)
-V - print version information and exit
thread-count - number of threads
```

```sh
./evp_rand -o evp_shared 10
```

## evp_pkey

This CLI tool that generates keys using a given algorithm.
Runs for 5 seconds and prints the average execution time per key generation.

Two modes of operation:
- evp_shared (default): Use EVP API and allow shared data between computations
- evp_isolated: Use EVP API and don't allow shared data between computations

```
Usage: evp_pkey [-h] [-t] [-o operation] [-V] thread-count
-h - print this help output
-t - terse output
-o operation - mode of operation. One of [evp_isolated, evp_shared] (default: evp_shared)
-a algorithm - algorithm for generated key. One of [RSA, X25519, X448, ED25519, ED448] (default: ED25519)
-V - print version information and exit
thread-count - number of threads
```

```sh
./evp_pkey -o evp_shared -a RSA 10
```
