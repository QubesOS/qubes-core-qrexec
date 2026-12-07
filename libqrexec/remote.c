/*
 * The Qubes OS Project, http://www.qubes-os.org
 *
 * Copyright (C) 2020 Paweł Marczewski <pawel@invisiblethingslab.com>
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
 *
 */

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <inttypes.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <limits.h>
#include <assert.h>

#include "libqrexec-utils.h"
#include "remote.h"

bool remote_rx_init(struct remote_rx *rx, size_t max_len)
{
    rx->data = malloc(sizeof(struct msg_header) + max_len);
    rx->max_len = max_len;
    rx->start = rx->end = 0;
    return rx->data != NULL;
}

void remote_rx_free(struct remote_rx *rx)
{
    free(rx->data);
    rx->data = NULL;
}

bool remote_rx_has_message(const struct remote_rx *rx)
{
    struct msg_header hdr;
    size_t held = rx->end - rx->start;

    if (held < sizeof(hdr))
        return false;
    memcpy(&hdr, rx->data + rx->start, sizeof(hdr));
    /* a header that is too big is reported by handle_remote_data_v2() */
    return hdr.len > rx->max_len || held >= sizeof(hdr) + hdr.len;
}

/*
 * Get the next message held in rx, reading from the vchan what it holds, up
 * to the size of the largest message (header and one chunk), so that a whole
 * message can be read with one vchan read.  Returns 1 and sets *hdr and
 * *data (a pointer into rx, valid until the next call) if there is one, 0 if
 * a whole message is not there yet, and -1 on error.
 */
static int next_message(libvchan_t *vchan, struct remote_rx *rx,
                        struct msg_header *hdr, char **data)
{
    const size_t size = sizeof(*hdr) + rx->max_len;

    for (;;) {
        size_t held = rx->end - rx->start;
        int ready;

        if (held >= sizeof(*hdr)) {
            memcpy(hdr, rx->data + rx->start, sizeof(*hdr));
            if (hdr->len > rx->max_len) {
                LOG(ERROR, "Too big data chunk received: %" PRIu32 " > %zu",
                    hdr->len, rx->max_len);
                return -1;
            }
            if (held >= sizeof(*hdr) + hdr->len) {
                *data = rx->data + rx->start + sizeof(*hdr);
                rx->start += sizeof(*hdr) + hdr->len;
                return 1;
            }
        }
        ready = libvchan_data_ready(vchan);
        if (ready <= 0)
            return 0;
        if (rx->start > 0) {
            memmove(rx->data, rx->data + rx->start, held);
            rx->start = 0;
            rx->end = held;
        }
        if ((size_t)ready > size - held)
            ready = (int)(size - held);
        if (libvchan_recv(vchan, rx->data + held, (size_t)ready) != ready)
            return -1;
        rx->end += (size_t)ready;
    }
}

int handle_remote_data_v2(
    libvchan_t *data_vchan, int stdin_fd, int *status,
    struct buffer *stdin_buf,
    bool replace_chars_stdout,
    bool replace_chars_stderr,
    bool is_service,
    struct remote_rx *rx)
{
    struct msg_header hdr;
    char *buf;
    int rc = REMOTE_ERROR, ret;
    bool msg_data_warned = false;

    /* do not receive any data if we have something already buffered */
    switch (flush_client_data(stdin_fd, stdin_buf)) {
        case WRITE_STDIN_OK:
            break;
        case WRITE_STDIN_BUFFERED:
            return REMOTE_OK;
        case WRITE_STDIN_ERROR:
            PERROR("write");
            return REMOTE_EOF;
    }

    while ((ret = next_message(data_vchan, rx, &hdr, &buf)) > 0) {
        switch (hdr.type) {
            /* handle both directions because this can be either server or client
             * of VM-VM connection */
            case MSG_DATA_STDIN:
            case MSG_DATA_STDOUT:
                if (hdr.type != (is_service ? MSG_DATA_STDIN : MSG_DATA_STDOUT) &&
                        !msg_data_warned) {
                    LOG(ERROR, is_service ? "client sent MSG_DATA_STDOUT" : "service sent MSG_DATA_STDIN");
                    msg_data_warned = true;
                }

                if (stdin_fd < 0)
                    /* discard the data */
                    continue;
                if (hdr.len == 0) {
                    rc = REMOTE_EOF;
                    goto out;
                } else {
                    if (replace_chars_stdout)
                        do_replace_chars(buf, hdr.len);
                    switch (write_stdin(stdin_fd, buf, hdr.len, stdin_buf)) {
                        case WRITE_STDIN_OK:
                            break;
                        case WRITE_STDIN_BUFFERED:
                            rc = REMOTE_OK;
                            goto out;
                        case WRITE_STDIN_ERROR:
                            if (!(errno == EPIPE || errno == ECONNRESET)) {
                                PERROR("write");
                            }
                            rc = REMOTE_EOF;
                            goto out;
                    }
                }
                break;
            case MSG_DATA_STDERR:
                if (is_service) {
                    LOG(ERROR, "client sent MSG_DATA_STDERR");
                    continue;
                }

                if (replace_chars_stderr)
                    do_replace_chars(buf, hdr.len);
                /* stderr of remote service, log locally */
                if (!write_all(2, buf, hdr.len)) {
                    PERROR("write");
                    /* only log the error */
                }
                break;
            case MSG_DATA_EXIT_CODE:
                if (is_service) {
                    LOG(ERROR, "client sent MSG_DATA_EXIT_CODE");
                    continue;
                }

                /* remote process exited, so there is no sense to send any data
                 * to it */
                if (hdr.len < sizeof(*status)) {
                    LOG(ERROR, "MSG_DATA_EXIT_CODE too short: %u < %zu",
                        hdr.len, sizeof(*status));
                    *status = 255;
                } else
                    memcpy(status, buf, sizeof(*status));
                rc = REMOTE_EXITED;
                goto out;
            default:
                LOG(ERROR, "unknown msg %d", hdr.type);
                rc = REMOTE_ERROR;
                goto out;
        }
    }
    if (ret == 0)
        rc = REMOTE_OK;
out:
    return rc;
}

int handle_input_v2(
    libvchan_t *vchan, int fd, int msg_type,
    struct prefix_data *prefix_data,
    const struct buffer *buffer,
    int dup_fd)
{
    /* The header is built in front of the data, so that each message goes
     * into the ring in one write: the peer is woken at most once for it, and
     * never finds a header without its data. */
    char *const msg = buffer->data;
    char *const buf = msg + sizeof(struct msg_header);
    size_t max_len;
    ssize_t len;
    struct msg_header hdr;
    int rc = REMOTE_ERROR, buf_space;

    if (buffer->buflen <= (int)sizeof(struct msg_header))
        abort();
    max_len = (size_t)buffer->buflen - sizeof(struct msg_header);

    static_assert(SSIZE_MAX >= INT_MAX, "can't happen on Linux");
    hdr.type = msg_type;
    while ((buf_space = libvchan_buffer_space(vchan)) > (int)sizeof(struct msg_header)) {
        len = buf_space - sizeof(struct msg_header);
        if ((size_t)len > max_len)
            len = max_len;
        if (prefix_data->len) {
            if ((size_t)len > prefix_data->len)
                len = prefix_data->len;
            memcpy(buf, prefix_data->data, len);
            prefix_data->data += len;
            prefix_data->len -= len;
        } else {
            len = read(fd, buf, len);
            if (dup_fd != -1 && len > 0)
                write_all(dup_fd, buf, (size_t)len);
            /* If the other side of the socket is a process that is already dead,
             * read from such socket could fail with ECONNRESET instead of
             * just 0. */
            if (len < 0 && errno == ECONNRESET)
                len = 0;
            if (len < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                    rc = REMOTE_OK;
                /* otherwise keep rc = REMOTE_ERROR */
                goto out;
            }
        }
        hdr.len = (uint32_t)len;
        memcpy(msg, &hdr, sizeof(hdr));
        /* do not fail on sending EOF (think: close()), it will be handled just below */
        if (libvchan_send(vchan, msg, sizeof(hdr) + len) != (int)(sizeof(hdr) + len) &&
                hdr.len != 0)
            goto out;

        if (len == 0) {
            rc = REMOTE_EOF;
            goto out;
        }
    }
    rc = REMOTE_OK;
out:
    return rc;
}

int send_exit_code(libvchan_t *vchan, int status)
{
    const struct msg_header hdr = {
        .type = MSG_DATA_EXIT_CODE,
        .len = sizeof(status),
    };
    char msg[sizeof(hdr) + sizeof(status)];

    /* one write, like handle_input_v2() */
    memcpy(msg, &hdr, sizeof(hdr));
    memcpy(msg + sizeof(hdr), &status, sizeof(status));
    if (libvchan_send(vchan, msg, sizeof(msg)) != (int)sizeof(msg)) {
        PERROR("send_exit_code");
        return -1;
    }
    return 0;
}
