const std = @import("std");
const posix = std.posix;
const windows = std.os.windows;
const builtin = @import("builtin");

/// Windows compatibility layer for socket operations
/// Provides shims for POSIX-only APIs that don't exist on Windows

pub const is_windows = builtin.os.tag == .windows;

/// Windows socket type (SOCKET is UINT_PTR on 64-bit)
pub const SOCKET = if (is_windows) windows.SOCKET else posix.fd_t;

/// Invalid socket constant
pub const INVALID_SOCKET: SOCKET = if (is_windows) windows.INVALID_SOCKET else -1;

/// Check if a socket value represents a valid socket
pub fn isValidSocket(sock: SOCKET) bool {
    if (is_windows) {
        return sock != INVALID_SOCKET;
    } else {
        return sock >= 0;
    }
}

/// Set socket to non-blocking mode
/// On POSIX: uses fcntl with O_NONBLOCK
/// On Windows: uses ioctlsocket with FIONBIO
pub fn setNonblocking(sock: SOCKET) !void {
    if (is_windows) {
        var nonblocking: u_long = 1;
        const result = windows.ws2_32.ioctlsocket(
            sock,
            windows.ws2_32.FIONBIO,
            &nonblocking,
        );
        if (result == windows.ws2_32.SOCKET_ERROR) {
            return error.SetNonblockingFailed;
        }
    } else {
        const flags = posix.fcntl(sock, posix.F.GETFL, 0) catch
            return error.GetFlagsFailed;
        try posix.fcntl(sock, posix.F.SETFL, flags | posix.O.NONBLOCK);
    }
}

/// Clear non-blocking mode (set to blocking)
pub fn clearNonblocking(sock: SOCKET) !void {
    if (is_windows) {
        var blocking: u_long = 0;
        const result = windows.ws2_32.ioctlsocket(
            sock,
            windows.ws2_32.FIONBIO,
            &blocking,
        );
        if (result == windows.ws2_32.SOCKET_ERROR) {
            return error.ClearNonblockingFailed;
        }
    } else {
        const flags = posix.fcntl(sock, posix.F.GETFL, 0) catch
            return error.GetFlagsFailed;
        try posix.fcntl(sock, posix.F.SETFL, flags & ~posix.O.NONBLOCK);
    }
}

/// Check if non-blocking mode is set
pub fn isNonblocking(sock: SOCKET) !bool {
    if (is_windows) {
        // Windows doesn't have a direct query for non-blocking mode via ioctlsocket
        // We'd need to use getsockopt with SIO_GET_NONBLOCKING, but it's not commonly available
        // For now, assume blocking (this is a limitation of the Windows API)
        _ = sock;
        return false;
    } else {
        const flags = posix.fcntl(sock, posix.F.GETFL, 0) catch
            return error.GetFlagsFailed;
        return (flags & posix.O.NONBLOCK) != 0;
    }
}

/// Close a socket
/// On POSIX: uses close()
/// On Windows: uses closesocket()
pub fn closeSocket(sock: SOCKET) void {
    if (is_windows) {
        _ = windows.ws2_32.closesocket(sock);
    } else {
        _ = posix.close(sock);
    }
}

/// Get the last error for a socket
/// On POSIX: uses errno
/// On Windows: uses WSAGetLastError()
pub fn getSocketError() i32 {
    if (is_windows) {
        return windows.ws2_32.WSAGetLastError();
    } else {
        return posix.errno();
    }
}

/// Check if an error code indicates the socket would block
pub fn isWouldBlock(err: i32) bool {
    if (is_windows) {
        return err == windows.ws2_32.WSAEWOULDBLOCK;
    } else {
        return err == posix.E.AGAIN or err == posix.E.INPROGRESS;
    }
}

/// Check if an error code indicates the connection is in progress
pub fn isInProgress(err: i32) bool {
    if (is_windows) {
        return err == windows.ws2_32.WSAEWOULDBLOCK or
               err == windows.ws2_32.WSAEINVAL;
    } else {
        return err == posix.E.INPROGRESS;
    }
}

/// Socket option levels and names (Windows-specific mappings)
pub const SOL_SOCKET = if (is_windows) windows.ws2_32.SOL_SOCKET else posix.SOL.SOCKET;
pub const SO_ERROR = if (is_windows) windows.ws2_32.SO_ERROR else posix.SO.ERROR;
pub const SO_RCVBUF = if (is_windows) windows.ws2_32.SO_RCVBUF else posix.SO.RCVBUF;
pub const SO_SNDBUF = if (is_windows) windows.ws2_32.SO_SNDBUF else posix.SO.SNDBUF;
pub const SO_REUSEADDR = if (is_windows) windows.ws2_32.SO_REUSEADDR else posix.SO.REUSEADDR;

/// Get socket option
pub fn getSocketOption(
    sock: SOCKET,
    level: i32,
    optname: i32,
    optval: *anyopaque,
    optlen: *u32,
) !void {
    if (is_windows) {
        const result = windows.ws2_32.getsockopt(
            sock,
            level,
            optname,
            optval,
            optlen,
        );
        if (result == windows.ws2_32.SOCKET_ERROR) {
            return error.GetSockOptFailed;
        }
    } else {
        const fd: posix.fd_t = @intCast(sock);
        try posix.getsockopt(fd, @enumFromInt(level), @enumFromInt(optname), optval, optlen);
    }
}

/// Set socket option
pub fn setSocketOption(
    sock: SOCKET,
    level: i32,
    optname: i32,
    optval: *const anyopaque,
    optlen: u32,
) !void {
    if (is_windows) {
        const result = windows.ws2_32.setsockopt(
            sock,
            level,
            optname,
            optval,
            optlen,
        );
        if (result == windows.ws2_32.SOCKET_ERROR) {
            return error.SetSockOptFailed;
        }
    } else {
        const fd: posix.fd_t = @intCast(sock);
        try posix.setsockopt(fd, @enumFromInt(level), @enumFromInt(optname), optval, optlen);
    }
}

/// Poll for socket events
/// On POSIX: uses poll()
/// On Windows: uses WSAPoll() or select() as fallback
pub const pollfd = struct {
    fd: SOCKET,
    events: i16,
    revents: i16,
};

pub const POLLIN: i16 = 0x001;
pub const POLLOUT: i16 = 0x004;
pub const POLLERR: i16 = 0x008;
pub const POLLHUP: i16 = 0x010;
pub const POLLNVAL: i16 = 0x020;

pub fn poll(fds: []pollfd, timeout_ms: i32) !usize {
    if (is_windows) {
        // Use WSAPoll if available, otherwise fall back to select
        const result = windows.ws2_32.WSAPoll(
            @ptrCast(fds.ptr),
            @intCast(fds.len),
            timeout_ms,
        );
        if (result == windows.ws2_32.SOCKET_ERROR) {
            return error.PollFailed;
        }
        return @intCast(result);
    } else {
        var posix_fds: [fds.len]posix.pollfd = undefined;
        for (fds, 0..) |f, i| {
            posix_fds[i] = .{
                .fd = @intCast(f.fd),
                .events = f.events,
                .revents = 0,
            };
        }
        const result = try posix.poll(&posix_fds, timeout_ms);
        // Copy back revents
        for (posix_fds, 0..) |f, i| {
            fds[i].revents = f.revents;
        }
        return result;
    }
}

/// Read from socket
/// On POSIX: uses read()
/// On Windows: uses recv()
pub fn read(sock: SOCKET, buf: []u8) !usize {
    if (is_windows) {
        const result = windows.ws2_32.recv(
            sock,
            buf.ptr,
            @intCast(buf.len),
            0,
        );
        if (result == windows.ws2_32.SOCKET_ERROR) {
            const err = windows.ws2_32.WSAGetLastError();
            if (isWouldBlock(err)) return error.WouldBlock;
            return error.RecvFailed;
        }
        return @intCast(result);
    } else {
        const fd: posix.fd_t = @intCast(sock);
        return posix.read(fd, buf);
    }
}

/// Write to socket
/// On POSIX: uses write()
/// On Windows: uses send()
pub fn write(sock: SOCKET, buf: []const u8) !usize {
    if (is_windows) {
        const result = windows.ws2_32.send(
            sock,
            buf.ptr,
            @intCast(buf.len),
            0,
        );
        if (result == windows.ws2_32.SOCKET_ERROR) {
            const err = windows.ws2_32.WSAGetLastError();
            if (isWouldBlock(err)) return error.WouldBlock;
            return error.SendFailed;
        }
        return @intCast(result);
    } else {
        const fd: posix.fd_t = @intCast(sock);
        return posix.write(fd, buf);
    }
}

/// Connect to address
pub fn connect(sock: SOCKET, addr: *const posix.sockaddr, addrlen: u32) !void {
    if (is_windows) {
        const result = windows.ws2_32.connect(
            sock,
            @ptrCast(addr),
            @intCast(addrlen),
        );
        if (result == windows.ws2_32.SOCKET_ERROR) {
            const err = windows.ws2_32.WSAGetLastError();
            if (isInProgress(err)) return error.InProgress;
            return error.ConnectFailed;
        }
    } else {
        const fd: posix.fd_t = @intCast(sock);
        try posix.connect(fd, addr);
    }
}

/// Bind to address
pub fn bind(sock: SOCKET, addr: *const posix.sockaddr, addrlen: u32) !void {
    if (is_windows) {
        const result = windows.ws2_32.bind(
            sock,
            @ptrCast(addr),
            @intCast(addrlen),
        );
        if (result == windows.ws2_32.SOCKET_ERROR) {
            return error.BindFailed;
        }
    } else {
        const fd: posix.fd_t = @intCast(sock);
        try posix.bind(fd, addr);
    }
}

/// Listen for connections
pub fn listen(sock: SOCKET, backlog: u32) !void {
    if (is_windows) {
        const result = windows.ws2_32.listen(sock, @intCast(backlog));
        if (result == windows.ws2_32.SOCKET_ERROR) {
            return error.ListenFailed;
        }
    } else {
        const fd: posix.fd_t = @intCast(sock);
        try posix.listen(fd, backlog);
    }
}

/// Accept incoming connection
pub fn accept(sock: SOCKET, addr: ?*posix.sockaddr, addrlen: ?*u32) !SOCKET {
    if (is_windows) {
        var win_addrlen: i32 = if (addrlen) |len| @intCast(len.*) else 0;
        const result = windows.ws2_32.accept(
            sock,
            if (addr) |a| @ptrCast(a) else null,
            if (addrlen != null) &win_addrlen else null,
        );
        if (result == windows.INVALID_SOCKET) {
            return error.AcceptFailed;
        }
        if (addrlen) |len| len.* = @intCast(win_addrlen);
        return result;
    } else {
        const fd: posix.fd_t = @intCast(sock);
        const result = try posix.accept(fd, addr, addrlen);
        return @intCast(result);
    }
}

/// Create a socket
pub fn socket(domain: i32, socket_type: i32, protocol: i32) !SOCKET {
    if (is_windows) {
        const result = windows.ws2_32.socket(
            @intCast(domain),
            @intCast(socket_type),
            @intCast(protocol),
        );
        if (result == windows.INVALID_SOCKET) {
            return error.SocketFailed;
        }
        return result;
    } else {
        const fd = try posix.socket(
            @enumFromInt(domain),
            @enumFromInt(socket_type),
            @enumFromInt(protocol),
        );
        return @intCast(fd);
    }
}

/// Shutdown socket
pub fn shutdown(sock: SOCKET, how: i32) !void {
    if (is_windows) {
        const result = windows.ws2_32.shutdown(sock, how);
        if (result == windows.ws2_32.SOCKET_ERROR) {
            return error.ShutdownFailed;
        }
    } else {
        const fd: posix.fd_t = @intCast(sock);
        try posix.shutdown(fd, @enumFromInt(how));
    }
}

/// Set socket to close on exec (POSIX only, no-op on Windows)
pub fn setCloseOnExec(sock: SOCKET) void {
    if (!is_windows) {
        _ = posix.fcntl(sock, posix.F.SETFD, posix.FD.CLOEXEC);
    }
}