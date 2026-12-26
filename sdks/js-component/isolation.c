// Satisfy libc's optional clock/stdio references inside the guest. No host
// capabilities. QuickJS reads the time while constructing a fresh context.
#include <wasi/api.h>

__wasi_errno_t __wrap___wasi_clock_time_get(__wasi_clockid_t id, __wasi_timestamp_t precision,
                                     __wasi_timestamp_t *now) {
    *now = 0;
    return 0;
}

__wasi_errno_t __wrap___wasi_fd_close(__wasi_fd_t fd) { return __WASI_ERRNO_BADF; }
__wasi_errno_t __wrap___wasi_fd_seek(__wasi_fd_t fd, __wasi_filedelta_t offset,
                             __wasi_whence_t whence, __wasi_filesize_t *result) {
    return __WASI_ERRNO_BADF;
}
__wasi_errno_t __wrap___wasi_fd_write(__wasi_fd_t fd, const __wasi_ciovec_t *iovs,
                              size_t len, __wasi_size_t *written) {
    return __WASI_ERRNO_BADF;
}
