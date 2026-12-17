# CPL3 HTTP/1.0 GET prototype

`src/user_http_get.c` is a small FAT16-loaded CPL3 `OS_ROOT` program. It makes one IPv4-literal request (`GET /northstar HTTP/1.0`) through the existing task-owned TCP socket syscalls, reads the bounded response, checks status and body framing, then closes the socket. It does not provide DNS lookup, TLS/HTTPS, redirects, chunked transfer, or a general-purpose browser.

The parser in `src/user_http_response.c` accepts HTTP/1.0 status lines, strict CRLF headers, and exactly one decimal `Content-Length`. It rejects malformed or folded headers, transfer encodings, missing/duplicate lengths, responses over 512 bytes, headers over 256 bytes, bodies over 256 bytes, truncation, and bytes beyond the declared body. Network syscall payloads remain copied through kernel-owned TCP buffers; the existing kernel authorizes each socket handle to its creating OS_ROOT task.

`tests/run-http-user-api-qemu.sh` runs parser boundary/negative cases and boots two BIOS/FAT16 Northstar QEMU guests. The first guest runs the CPL3 client; the second runs a CPL3 `OS_ROOT` responder using the same bind/listen/accept/send/receive/close API.
