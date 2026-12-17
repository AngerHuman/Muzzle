package main

import (
	"bufio"
	"errors"
	"io"
)

// Matches the default of the official Go and Rust MCP SDKs.
const maxMessageBytes = 16 * 1024 * 1024

// readLine reads one newline-terminated message without buffering more than
// maxBytes of it.
//
// An oversized line is dropped and the reader resynchronises to the next '\n',
// so the session stays usable — the same policy as the official Rust MCP SDK.
// bufio.Scanner cannot do this: it stops permanently on ErrTooLong and leaves
// the stream desynchronised.
func readLine(reader *bufio.Reader, maxBytes int) (line []byte, oversized bool, eof bool, err error) {
	var buffer []byte
	discarding := false

	for {
		chunk, readErr := reader.ReadSlice('\n')

		if readErr == nil {
			// chunk includes the trailing newline.
			data := chunk[:len(chunk)-1]
			if !discarding {
				if len(buffer)+len(data) > maxBytes {
					discarding = true
					buffer = nil
				} else {
					buffer = append(buffer, data...)
				}
			}
			if discarding {
				return nil, true, false, nil
			}
			return buffer, false, false, nil
		}

		if errors.Is(readErr, bufio.ErrBufferFull) {
			if !discarding {
				if len(buffer)+len(chunk) > maxBytes {
					discarding = true
					buffer = nil
				} else {
					buffer = append(buffer, chunk...)
				}
			}
			continue
		}

		if errors.Is(readErr, io.EOF) {
			if discarding {
				return nil, true, false, nil
			}
			if len(buffer)+len(chunk) > maxBytes {
				return nil, true, false, nil
			}
			buffer = append(buffer, chunk...)
			if len(buffer) == 0 {
				return nil, false, true, nil
			}
			return buffer, false, false, nil
		}

		return nil, false, false, readErr
	}
}
