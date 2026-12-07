/*
 * Checks what handle_input_v2() and send_exit_code() send over vchan: every
 * vchan write must be exactly one message (a header and all of its data), no
 * larger than the free space or the maximum chunk, and the data must be the
 * prefix data and then the input, in order, followed by one EOF message.
 * Data read from the input must also be copied, in order, to the log FD if
 * there is one.  A failed write must stop the sending, and must be reported
 * unless it was the EOF message; a failed exit code must be reported.
 *
 * Input: 2 bytes and bit 0 of the third byte give the free space in the ring
 * (up to 131071 bytes).  The rest of the third byte selects the protocol
 * version (bit 1: 64 KiB chunks instead of 4 KiB), the message type
 * (bits 2-3), whether the data is also copied to a log FD (bit 4), whether
 * the free space shrinks as messages are sent (bit 5; the ring is then
 * emptied between calls, as the peer would do), whether a vchan write fails
 * (bit 6; the last byte modulo 8 is how many writes succeed before it, and
 * its bit 3 makes the write return 0 instead of -1), and whether sending the
 * exit code fails (bit 7).  The fourth byte is how many of the following
 * bytes are prefix data, as qrexec-client-vm sends before the program's
 * output; the rest is what the local program writes.
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdint.h>

#include "libqrexec-utils.h"
#include "remote.h"
#include "fuzz.h"

void _Noreturn fuzz_exit(int status) {
    abort();
}

static const uint8_t *expected, *logged;
static size_t expected_left, logged_left, max_chunk;
static uint32_t msg_type;
static bool eof_sent, ring_fills, expect_exit, send_failed, fail_zero, exit_fails;
static int exit_status, exit_messages, sends, fail_at;
static uint32_t failed_len;

static void check(bool ok, const char *what) {
    if (!ok) {
        fprintf(stderr, "qrexec_input_fuzzer: %s\n", what);
        abort();
    }
}

static int check_send(fuzz_file_t *file, const void *data, size_t size) {
    struct msg_header hdr;
    const char *payload = (const char *)data + sizeof(hdr);

    check(size >= sizeof(hdr), "write shorter than a header");
    check(size <= (size_t)file->buffer_space, "write larger than the free space");
    memcpy(&hdr, data, sizeof(hdr));
    check(hdr.len == size - sizeof(hdr), "message not sent in one write");
    if (expect_exit) {
        check(hdr.type == MSG_DATA_EXIT_CODE, "wrong exit code message type");
        check(hdr.len == sizeof(exit_status), "wrong exit code message length");
        check(memcmp(payload, &exit_status, sizeof(exit_status)) == 0,
              "wrong exit code");
        exit_messages++;
        if (exit_fails)
            return -1;
    } else {
        check(!send_failed, "message after a failed write");
        if (sends++ == fail_at) {
            send_failed = true;
            failed_len = hdr.len;
            return fail_zero ? 0 : -1;
        }
        check(!eof_sent, "message after EOF");
        check(hdr.type == msg_type, "wrong message type");
        check(hdr.len <= max_chunk, "message larger than the maximum chunk");
        check(hdr.len <= expected_left, "more data than the input");
        check(memcmp(payload, expected, hdr.len) == 0,
              "data differs from the input");
        expected += hdr.len;
        expected_left -= hdr.len;
        if (hdr.len == 0)
            eof_sent = true;
    }
    if (ring_fills)
        file->buffer_space -= (int)size;
    return (int)size;
}

static ssize_t check_log(fuzz_file_t *file, const void *buf, size_t count) {
    (void)file;
    check(count <= logged_left, "more data logged than read");
    check(memcmp(buf, logged, count) == 0, "logged data differs from the input");
    logged += count;
    logged_left -= count;
    return (ssize_t)count;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const uint32_t types[] = {
        MSG_DATA_STDIN, MSG_DATA_STDOUT, MSG_DATA_STDERR, MSG_DATA_STDERR,
    };
    fuzz_file_t *vchan_file, *input_file, *log_file;
    struct prefix_data prefix;
    struct buffer buffer;
    size_t prefix_len, calls;
    bool log;
    int space, rc = REMOTE_OK;

    if (size < 4)
        return 0;
    space = data[0] | data[1] << 8 | (data[2] & 1) << 16;
    max_chunk = max_data_chunk_size(
        (data[2] & 2) ? QREXEC_PROTOCOL_V3 : QREXEC_PROTOCOL_V2);
    msg_type = types[(data[2] >> 2) & 3];
    log = (data[2] & 0x10) != 0;
    ring_fills = (data[2] & 0x20) != 0;
    prefix_len = data[3] < size - 4 ? data[3] : size - 4;
    prefix.data = (const char *)data + 4;
    prefix.len = prefix_len;
    expected = data + 4;
    expected_left = size - 4;
    logged = data + 4 + prefix_len;
    logged_left = size - 4 - prefix_len;
    eof_sent = expect_exit = send_failed = false;
    exit_messages = sends = 0;
    fail_at = (data[2] & 0x40) ? data[size - 1] % 8 : -1;
    fail_zero = (data[size - 1] & 8) != 0;
    exit_fails = (data[2] & 0x80) != 0;

    vchan_file = fuzz_file_create(0, NULL, 0);
    vchan_file->send_hook = check_send;
    input_file = fuzz_file_create(1, data + 4 + prefix_len, size - 4 - prefix_len);
    log_file = fuzz_file_create(2, NULL, 0);
    log_file->write_hook = check_log;
    buffer.buflen = (int)(sizeof(struct msg_header) + max_chunk);
    buffer.data = malloc((size_t)buffer.buflen);
    if (buffer.data == NULL)
        abort();

    /* Each call sends at least one byte while there is room, so the input
     * needs at most one call per byte, plus one for EOF. */
    for (calls = 0; calls <= size; calls++) {
        vchan_file->buffer_space = space;
        rc = handle_input_v2(vchan_file, input_file->fd, (int)msg_type, &prefix,
                             &buffer, log ? log_file->fd : -1);
        if (rc != REMOTE_OK || space <= (int)sizeof(struct msg_header))
            break;
    }
    if (send_failed) {
        /* a failed EOF is not an error: the peer may be gone already */
        check(rc == (failed_len ? REMOTE_ERROR : REMOTE_EOF),
              "failed write not reported");
    } else if (space > (int)sizeof(struct msg_header)) {
        check(rc == REMOTE_EOF, "did not report EOF");
        check(eof_sent && expected_left == 0, "input not sent to the end");
        check(!log || logged_left == 0, "input not logged to the end");
    } else {
        check(rc == REMOTE_OK, "failed without room");
        check(expected_left == size - 4, "sent without room");
    }

    expect_exit = true;
    exit_status = data[0] | data[size - 1] << 8;
    vchan_file->buffer_space = 1 << 20;
    check(send_exit_code(vchan_file, exit_status) == (exit_fails ? -1 : 0),
          "send_exit_code result does not match the write");
    check(exit_messages == 1, "exit code not sent in one write");

    free(buffer.data);
    fuzz_file_destroy(log_file);
    fuzz_file_destroy(input_file);
    fuzz_file_destroy(vchan_file);
    return 0;
}
