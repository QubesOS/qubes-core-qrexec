/*
 * Checks handle_remote_data_v2() against a simple reference parser, with
 * the vchan data arriving in pieces over many calls and a local program
 * that takes only part of the data at a time.  What reaches the local
 * program (stdin) and stderr, the exit code, EOF and errors must be the
 * same as when the messages are parsed one after the other.  Each vchan
 * read must take what the ring holds, up to the room left for the largest
 * message, so that a whole message can be read at once.
 *
 * Input: one flag byte (bit 0: 64 KiB chunks instead of 4 KiB; bit 1: the
 * service side; bits 2-3: replace special characters on stdout/stderr;
 * bit 4: a small chunk limit instead, the next byte plus 1; bit 5: the
 * local program closes its stdin, so that writes fail with EPIPE, the second
 * time it takes nothing; bit 6: the first vchan read after all the data
 * arrived fails), the chunk limit byte, one byte S, then S schedule bytes
 * (how many bytes arrive in each call, and how many the local program
 * takes), then the data sent by the peer.
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdint.h>
#include <errno.h>

#include "libqrexec-utils.h"
#include "remote.h"
#include "fuzz.h"

void _Noreturn fuzz_exit(int status) {
    abort();
}

static void check(bool ok, const char *what) {
    if (!ok) {
        fprintf(stderr, "qrexec_remote_stream_fuzzer: %s\n", what);
        abort();
    }
}

/* What the reference parser expects, and what handle_remote_data_v2() did. */
static uint8_t *want_stdin, *want_stderr;
static size_t want_stdin_len, want_stderr_len, got_stdin_len, got_stderr_len;
static size_t stdin_budget;
static bool break_stdin, stdin_broken, fail_recv, recv_failed, all_arrived;
static int stdin_full;
static const struct remote_rx *cur_rx;

static int check_recv(fuzz_file_t *file, size_t size) {
    size_t held = cur_rx->end - cur_rx->start;
    size_t room = sizeof(struct msg_header) + cur_rx->max_len - held;
    size_t want = file->input_size < room ? file->input_size : room;

    check(size == want,
          "vchan read is not what the ring holds, up to the room left");
    if (fail_recv && all_arrived) {
        recv_failed = true;
        return -1;
    }
    return 0;
}

static ssize_t take_stdin(fuzz_file_t *file, const void *buf, size_t count) {
    (void)file;
    /* the first time, data is buffered; the second time, it is dropped */
    if (stdin_budget == 0 && break_stdin && stdin_full++ > 0)
        stdin_broken = true;
    if (stdin_broken) {
        errno = EPIPE;
        return -1;
    }
    if (stdin_budget == 0) {
        errno = EAGAIN;
        return -1;
    }
    if (count > stdin_budget)
        count = stdin_budget;
    stdin_budget -= count;
    check(got_stdin_len + count <= want_stdin_len, "more data on stdin than sent");
    check(memcmp(buf, want_stdin + got_stdin_len, count) == 0,
          "stdin data differs from what was sent");
    got_stdin_len += count;
    return (ssize_t)count;
}

static ssize_t take_stderr(fuzz_file_t *file, const void *buf, size_t count) {
    (void)file;
    check(got_stderr_len + count <= want_stderr_len, "more data on stderr than sent");
    check(memcmp(buf, want_stderr + got_stderr_len, count) == 0,
          "stderr data differs from what was sent");
    got_stderr_len += count;
    return (ssize_t)count;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct msg_header hdr;
    struct buffer stdin_buf = { .data = NULL, .buflen = 0 };
    struct remote_rx rx;
    fuzz_file_t *vchan_file, *stdin_file, *stderr_file;
    const uint8_t *sched, *stream;
    size_t nsched, stream_len, max_len, pos, arrived, turn;
    bool is_service, repl_out, repl_err;
    bool want_eof = false, want_exit = false, want_error = false;
    bool got_eof = false, got_exit = false, got_error = false, done = false;
    int want_status = -1, status = -1, stdin_fd;
    uint8_t *copy;

    if (size < 3 || (size_t)data[2] + 3 > size)
        return 0;
    if (data[0] & 0x10)
        max_len = 1 + (size_t)data[1];
    else
        max_len = max_data_chunk_size((data[0] & 1) ? QREXEC_PROTOCOL_V3 : QREXEC_PROTOCOL_V2);
    is_service = (data[0] & 2) != 0;
    repl_out = (data[0] & 4) != 0;
    repl_err = (data[0] & 8) != 0;
    break_stdin = (data[0] & 0x20) != 0;
    stdin_broken = false;
    stdin_full = 0;
    fail_recv = (data[0] & 0x40) != 0;
    recv_failed = all_arrived = false;
    nsched = data[2];
    sched = data + 3;
    stream = data + 3 + nsched;
    stream_len = size - 3 - nsched;

    /* Reference: parse the messages one after the other.  Data messages go
     * to stdin until EOF (after which the caller closes stdin and later data
     * is dropped); stderr and exit code messages only reach a client. */
    want_stdin = malloc(stream_len + 1);
    want_stderr = malloc(stream_len + 1);
    copy = malloc(stream_len + 1);
    if (!want_stdin || !want_stderr || !copy)
        abort();
    want_stdin_len = want_stderr_len = got_stdin_len = got_stderr_len = 0;
    for (pos = 0; pos + sizeof(hdr) <= stream_len; ) {
        memcpy(&hdr, stream + pos, sizeof(hdr));
        if (hdr.len > max_len) {
            want_error = true;
            break;
        }
        if (pos + sizeof(hdr) + hdr.len > stream_len)
            break;
        memcpy(copy, stream + pos + sizeof(hdr), hdr.len);
        pos += sizeof(hdr) + hdr.len;
        if (hdr.type == MSG_DATA_STDIN || hdr.type == MSG_DATA_STDOUT) {
            if (want_eof)
                continue;
            if (hdr.len == 0) {
                want_eof = true;
                continue;
            }
            if (repl_out)
                do_replace_chars((char *)copy, hdr.len);
            memcpy(want_stdin + want_stdin_len, copy, hdr.len);
            want_stdin_len += hdr.len;
        } else if (hdr.type == MSG_DATA_STDERR) {
            if (is_service)
                continue;
            if (repl_err)
                do_replace_chars((char *)copy, hdr.len);
            memcpy(want_stderr + want_stderr_len, copy, hdr.len);
            want_stderr_len += hdr.len;
        } else if (hdr.type == MSG_DATA_EXIT_CODE) {
            if (is_service)
                continue;
            want_exit = true;
            if (hdr.len < sizeof(int))
                want_status = 255;
            else
                memcpy(&want_status, copy, sizeof(int));
        } else {
            want_error = true;
            break;
        }
    }

    vchan_file = fuzz_file_create(1, stream, 0);
    vchan_file->recv_check = check_recv;
    cur_rx = &rx;
    stdin_file = fuzz_file_create(0, NULL, 0);
    stdin_file->open_read = false;
    stdin_file->write_hook = take_stdin;
    stderr_file = fuzz_file_create(2, NULL, 0);
    stderr_file->open_read = false;
    stderr_file->write_hook = take_stderr;
    if (!remote_rx_init(&rx, max_len))
        abort();

    /* Each call makes progress while data or stdin room is there, so the
     * bound only stops a stuck parser. */
    stdin_fd = stdin_file->fd;
    arrived = 0;
    for (turn = 0; turn < 4 * stream_len + 64; turn++) {
        /* at least one byte arrives in each call */
        size_t piece = nsched ? 1 + (size_t)sched[turn % nsched] : stream_len;
        if (piece > stream_len - arrived)
            piece = stream_len - arrived;
        vchan_file->input_size += piece;
        arrived += piece;
        all_arrived = arrived == stream_len;
        /* the local program may take nothing (EAGAIN), but not twice in a row */
        stdin_budget = (turn & 1) + (nsched ? sched[(turn + 1) % nsched] : stream_len);
        switch (handle_remote_data_v2(vchan_file, stdin_fd, &status, &stdin_buf,
                                      repl_out, repl_err, is_service, &rx)) {
            case REMOTE_OK:
                break;
            case REMOTE_EOF:
                /* as qrexec_process_io() does */
                got_eof = true;
                stdin_fd = -1;
                break;
            case REMOTE_EXITED:
                got_exit = true;
                break;
            case REMOTE_ERROR:
                got_error = true;
                break;
        }
        if (got_error)
            break;
        /* once stdin is broken, what is buffered for it is never written */
        if (arrived == stream_len && vchan_file->input_size == 0 &&
                (stdin_broken || !buffer_len(&stdin_buf)) &&
                !remote_rx_has_message(&rx)) {
            done = true;
            break;
        }
    }

    check(done || got_error, "parser stopped making progress");
    check(got_error == (want_error || recv_failed),
          "error not reported as for the messages sent");
    if (!want_error && !recv_failed) {
        /* a closed stdin is reported as EOF, and later data is dropped */
        check(got_eof == (want_eof || stdin_broken),
              "EOF not reported as for the messages sent");
        check(got_exit == want_exit, "exit code not reported as for the messages sent");
        check(!want_exit || status == want_status, "wrong exit code");
        check(stdin_broken || got_stdin_len == want_stdin_len,
              "not all stdin data delivered");
        check(got_stderr_len == want_stderr_len, "not all stderr data delivered");
    }

    buffer_free(&stdin_buf);
    remote_rx_free(&rx);
    free(copy);
    free(want_stdin);
    free(want_stderr);
    fuzz_file_destroy(stderr_file);
    fuzz_file_destroy(stdin_file);
    fuzz_file_destroy(vchan_file);
    return 0;
}
