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

## quic_server

The `quic_server` test measures what a QUIC server costs:
[SSL_new_listener()](https://docs.openssl.org/master/man3/SSL_new_listener/)
on a QUIC method, `SSL_accept_connection()`, the connections it hands out and
their streams.

### Why the server has a test of its own

A QUIC server has one UDP socket for all its peers, and much of what it does
for a datagram is not cryptography but bookkeeping:

* It finds the connection that a datagram belongs to by the connection ID in
  the datagram, and it checks whether the datagram is a stateless reset.
* In the connection it finds the stream that a frame names. A connection
  carries many streams, and they come and go all the time: with HTTP/3 every
  request is a stream.
* It remembers every packet it has sent until the peer acknowledges it.
* All of that is entered when a connection or a stream begins, and removed
  when it ends.

`ssl_poll_perf` above runs a client and a server over sockets and reports how
long the exchange took, with the client and the kernel in it. This test times
the server alone, in four situations in each of which one kind of that
bookkeeping is a large part of the work, so that a change to it shows even
where it is a few percent of the whole:

* What does a connection cost the server, from its first datagram to
  `SSL_free()`, and does it cost more when the server has many connections
  already?
* What does it cost to receive a datagram for one of many connections?
* What does a stream cost, from the request that opens it to the response
  that ends it?
* What does a datagram of data cost that the server sends, with few and with
  many packets unacknowledged?

### How it measures

* There is no real network. An in-memory datagram pair stands in for it: the
  listener owns one end, the test owns the other, where it sends the clients'
  datagrams from their source addresses and where it hands the server's
  datagrams to the client they are addressed to. The figures are therefore the
  cost of the library alone, without the kernel, and they repeat well.
* The clients are real QUIC clients in the same process, but the clock runs
  only inside the calls a server makes: to the listener, to the connections it
  got from it and to their streams. What the clients cost is in no figure.
* The server handles events in one place, the way a server with many
  connections has to. Its connections are in the explicit event handling mode
  (`SSL_set_event_handling_mode()`), and it calls `SSL_handle_events()` on the
  listener when datagrams have arrived and after it has written. A call takes
  in up to 32 datagrams, so the server repeats it until none is left.
  `SSL_read()`, `SSL_write()` and the other calls then only move data.
* The listener has every client confirm its address with a Retry before the
  handshake, as it does unless it is told not to.
* The test has a nanosecond clock of its own, as many of the timed calls take
  less than a microsecond.
* An ECDSA certificate, an X25519 key exchange and AES-128-GCM keep the share
  of the cryptography small, so that what the server does besides shows.

The figures are there to be compared: the same mode with few connections and
with many, with one revision of OpenSSL and the next.

It is built only for an OpenSSL that has a QUIC server (3.5 and later).

### Options

```
quic_server [-t] [-f field] [-V] [-m mode] [-c conns] [-e idle] [-s streams]
            [-n count] [-w kib] [-C cpu] <certsdir>
-t - produce terse output: the bare value of one field.
-f - the field that -t prints, one of those the mode reports (see below).
-V - print version information and exit.
-m - what to measure: hs, est (default), streams or send.
-c - connections: in flight at a time (hs), established (est, streams, send).
-e - established connections that stay idle (hs).
-s - streams open at a time on a connection (streams), up to 100.
-n - handshakes in all (hs), records per connection (est), streams per
     connection (streams), MiB per connection (send).
-w - KiB the server writes to a stream at a time (send), up to 1024.
-C - pin the test to a CPU. Linux only.
certsdir - directory where the test can locate server-ecdsa-cert.pem and
           server-ecdsa-key.pem (test/certs of OpenSSL).
```

A mode takes only the options that are listed for it below. A connection and
its client take about 200 KB of memory together.

### Modes

Each mode answers one question.

#### hs: connections that come and go

*What does a connection cost the server, and does it cost more when the server
has many connections already?*

Options: `-c 16 -e 0 -n 1024`.

`-e` clients connect first and stay, with nothing to do. Then `-n` clients do
a complete handshake each, `-c` of them at a time: the Retry that confirms the
address, then the handshake proper with the server's certificate. The clock
runs in `SSL_handle_events()` of the listener, in `SSL_accept_connection()`
and in `SSL_do_handshake()` of the connections it returns. When the handshakes
of `-c` clients are complete the clients go away, and the server frees its
connections to them.

* `handshakes`: the handshakes that were done, `-n` rounded up to a multiple
  of `-c`.
* `server_us_per_hs`: the server's time for one handshake.
* `hs_per_sec`: the same as a rate, the handshakes that one CPU of a server
  could do in a second. It is not a rate over the time the test ran.
* `free_us`: `SSL_free()` of a server connection, which takes the connection
  and its connection IDs out of the listener.

Run it with `-e 0` and with a large `-e`: the difference is what a new
connection pays for the ones the server has already, although they have
nothing to do.

A connection that is idle for 30 seconds is closed. The test gives up when the
connections of `-e` have been idle for 20 seconds and asks for a smaller `-e`
or `-n`.

#### est: datagrams to established connections

*What does it cost the server to receive a datagram, when all its connections
get theirs from one socket?*

Options: `-c 32 -n 4000`.

The test establishes `-c` connections with one stream each. Then, `-n` times,
every client sends a record of 64 bytes, which is a datagram of its own, and
the server handles events and reads the record from each of its streams with
`SSL_read()`. The clock runs in both.

* `records`: the records the server read.
* `miss`: the records it did not get in four attempts. It ought to be 0; if
  it is not, the attempts that failed are part of the next figure.
* `server_us_per_record`: the server's time to receive one record.

After every 32 datagrams it takes in, the server looks at every connection it
has. With up to 32 connections that is once for a record of each; with more,
a record also pays for the connections whose turn it is not. Run it with
`-c 32` and with `-c 1024`: the first is what the datagram itself costs, the
difference is what the number of connections adds to it.

#### streams: requests on streams of their own

*What does a stream cost the server, from the request that opens it to the
response that ends it?*

Options: `-c 1 -s 64 -n 100000`.

This is what HTTP/3 does. On each of `-c` connections the client sends `-n`
requests of 64 bytes, every request on a new stream that it ends with the
request, `-s` of them open at a time. The server handles events, and for every
request it accepts the stream (`SSL_accept_stream()`), reads the request,
writes a response of 64 bytes, ends the stream (`SSL_stream_conclude()`) and
frees it; then it handles events again, which sends the responses. The client
reads a response, frees the stream and opens the next one.

* `streams`: the requests the server answered.
* `server_us_per_stream`: the server's time for one of them.
* `streams_per_sec`: the same as a rate, for one CPU of a server.

With `-s 64` the requests of a turn share a few datagrams, and so do the
responses: the figure is what the stream itself costs. With `-s 1` every
request and every response is a datagram of its own, and the figure is a
stream and two datagrams. A peer may have 100 streams open at a time, which
is the limit the library sets and the most that `-s` takes.

#### send: data that the server sends

*What does it cost the server to send a datagram of data, and does it depend
on how much is on its way at a time?*

Options: `-c 1 -n 256 -w 16`.

Every client opens a stream, and the server sends `-n` MiB on each of them.
In one turn it writes `-w` KiB to every stream with `SSL_write()`, or as much
of it as the stream takes, and handles events: that sends what the congestion
window allows and takes in the acknowledgements of what was sent before. The
clients read the data and acknowledge it. The clock runs in the server's
writes and in its event handling.

* `mbytes`: the data the clients received, in MiB.
* `dgrams`: the datagrams the server sent.
* `server_us_per_dgram`: the server's time for one of them.
* `mbytes_per_sec`: MiB per second of the server's time, what one CPU of a
  server could send. It is not a rate over the time the test ran.

The server keeps a record of every packet until it is acknowledged. With a
small `-w` about a dozen packets are unacknowledged at a time, with `-w 512`
a few hundred. Run it with both: the difference is what the packets on their
way cost the ones that follow.

### Output

The output is one line: what was run, then `name=value` fields, for example

```
$ ./quic_server -m hs -e 1024 /path/to/openssl/test/certs
hs C=16 E=1024 handshakes=1024 server_us_per_hs=384.5 hs_per_sec=2601 free_us=3.38
$ ./quic_server -m streams /path/to/openssl/test/certs
streams E=1 S=64 streams=100000 server_us_per_stream=0.620 streams_per_sec=1611799
```

With `-t` the output is one bare number, as with the other tools: it is what
a script takes, and what the nightly performance runs store, one value per
run. The number is the mode's main figure, unless `-f` names another of the
mode's fields.

| Mode | `-t` prints |
|------|-------------|
| `hs` | `server_us_per_hs` |
| `est` | `server_us_per_record` |
| `streams` | `server_us_per_stream` |
| `send` | `server_us_per_dgram` |

```
$ ./quic_server -t -m hs /path/to/openssl/test/certs
100.9
$ ./quic_server -t -f hs_per_sec -m hs /path/to/openssl/test/certs
10000
```

The differences that this test is for are often a few percent. Pin it to a
CPU with `-C` where that is possible, run it several times and compare the
best or the median of the runs.

### Examples

A figure tells most next to the one of a second run. In these, `$certs` is the
`test/certs` directory of OpenSSL.

```
# What does a connection cost, and what does SSL_free() of it cost? Does a
# new connection pay for 1024 that are there already? Compare
# server_us_per_hs and free_us.
./quic_server -m hs $certs
./quic_server -m hs -e 1024 $certs

# What does a datagram cost the server, and what does the number of
# connections add? Compare server_us_per_record.
./quic_server -m est -c 32 $certs
./quic_server -m est -c 1024 -n 100 $certs

# What does a stream cost, and what do the two datagrams add that a request
# and its response take when they travel alone? Compare server_us_per_stream.
./quic_server -m streams $certs
./quic_server -m streams -s 1 $certs

# What does a datagram of data cost, with a dozen packets on their way and
# with hundreds? Compare server_us_per_dgram.
./quic_server -m send -w 16 $certs
./quic_server -m send -w 512 $certs

# One number per run, for a script or the nightly runs: -t prints the main
# figure of the mode, and with -f another of its fields. -C 2 pins the test
# to CPU 2 on Linux.
./quic_server -t -C 2 -m hs $certs         # server_us_per_hs
./quic_server -t -C 2 -m est $certs        # server_us_per_record
./quic_server -t -C 2 -m streams $certs    # server_us_per_stream
./quic_server -t -C 2 -m send $certs       # server_us_per_dgram
./quic_server -t -C 2 -f free_us -m hs $certs
```

The `run` target of the build runs every mode with its default options, with
and without `-t`.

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
