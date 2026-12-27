use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::ptr;

use crate::protocol::{RawReply, RawRequest, SendFd};

pub fn set_nonblocking(fd: RawFd, nonblocking: bool) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let next = if nonblocking {
        flags | libc::O_NONBLOCK
    } else {
        flags & !libc::O_NONBLOCK
    };
    if unsafe { libc::fcntl(fd, libc::F_SETFL, next) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn create_pipe_cloexec() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

pub fn create_unix_socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    let ret = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn wait_fd(fd: RawFd, events: i16) -> io::Result<()> {
    let mut pfd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    loop {
        let ret = unsafe { libc::poll(&mut pfd, 1, -1) };
        if ret >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    }
}

pub fn read_exact_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<bool> {
    let mut read_total = 0;
    while read_total < buf.len() {
        let ret = unsafe {
            libc::read(
                fd,
                buf[read_total..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - read_total,
            )
        };
        if ret > 0 {
            read_total += ret as usize;
            continue;
        }
        if ret == 0 {
            if read_total == 0 {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("partial read ({read_total}/{})", buf.len()),
            ));
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EAGAIN) => wait_fd(fd, libc::POLLIN)?,
            _ => return Err(err),
        }
    }
    Ok(true)
}

pub fn write_all_fd(fd: RawFd, buf: &[u8]) -> io::Result<()> {
    let mut written = 0;
    while written < buf.len() {
        let ret = unsafe {
            libc::write(
                fd,
                buf[written..].as_ptr() as *const libc::c_void,
                buf.len() - written,
            )
        };
        if ret > 0 {
            written += ret as usize;
            continue;
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EAGAIN) => wait_fd(fd, libc::POLLOUT)?,
            _ => return Err(err),
        }
    }
    Ok(())
}

pub fn read_raw_request(fd: RawFd) -> io::Result<Option<RawRequest>> {
    let mut req = RawRequest::zeroed();
    if !read_exact_fd(fd, &mut req.fixed)? {
        return Ok(None);
    }
    let var_len = req.request_size() as usize;
    if var_len > 0 {
        req.data.resize(var_len, 0);
        if !read_exact_fd(fd, &mut req.data)? {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF while reading request vararg payload",
            ));
        }
    }
    Ok(Some(req))
}

pub fn write_raw_request(fd: RawFd, req: &RawRequest) -> io::Result<()> {
    write_all_fd(fd, &req.fixed)?;
    if !req.data.is_empty() {
        write_all_fd(fd, &req.data)?;
    }
    Ok(())
}

pub fn read_raw_reply(fd: RawFd) -> io::Result<Option<RawReply>> {
    let mut reply = RawReply::zeroed();
    if !read_exact_fd(fd, &mut reply.fixed)? {
        return Ok(None);
    }
    let var_len = reply.reply_size() as usize;
    if var_len > 0 {
        reply.data.resize(var_len, 0);
        if !read_exact_fd(fd, &mut reply.data)? {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF while reading reply vararg payload",
            ));
        }
    }
    Ok(Some(reply))
}

pub fn write_raw_reply(fd: RawFd, reply: &RawReply) -> io::Result<()> {
    write_all_fd(fd, &reply.fixed)?;
    if !reply.data.is_empty() {
        write_all_fd(fd, &reply.data)?;
    }
    Ok(())
}

#[repr(C, align(8))]
struct CmsgBuf([u8; 64]);

pub fn send_fd_msg(sock: RawFd, payload: &[u8], unix_fd: Option<RawFd>) -> io::Result<()> {
    let mut cmsg_buf = CmsgBuf([0u8; 64]);
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut msghdr: libc::msghdr = unsafe { std::mem::zeroed() };
    msghdr.msg_iov = &mut iov;
    msghdr.msg_iovlen = 1;

    if let Some(fd) = unix_fd {
        let cmsg_len = unsafe { libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) } as usize;
        msghdr.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
        msghdr.msg_controllen = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as _;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msghdr);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = cmsg_len as _;
            ptr::copy_nonoverlapping(
                &fd as *const RawFd as *const u8,
                libc::CMSG_DATA(cmsg),
                std::mem::size_of::<RawFd>(),
            );
        }
    }

    loop {
        let ret = unsafe { libc::sendmsg(sock, &msghdr, libc::MSG_NOSIGNAL) };
        if ret == payload.len() as isize {
            return Ok(());
        }
        if ret >= 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("partial sendmsg ({ret}/{})", payload.len()),
            ));
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EAGAIN) => wait_fd(sock, libc::POLLOUT)?,
            _ => return Err(err),
        }
    }
}

/// Returns:
/// - `Ok(None)` on `EAGAIN` (nonblocking socket with no queued message)
/// - `Ok(Some(None))` on clean EOF (0 bytes)
/// - `Ok(Some(Some((received_fd_opt))))` on successful message read
#[allow(clippy::type_complexity)]
pub fn recv_fd_msg(
    sock: RawFd,
    payload: &mut [u8],
) -> io::Result<Option<Option<Option<OwnedFd>>>> {
    let mut cmsg_buf = CmsgBuf([0u8; 64]);
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut msghdr: libc::msghdr = unsafe { std::mem::zeroed() };
    msghdr.msg_iov = &mut iov;
    msghdr.msg_iovlen = 1;
    msghdr.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
    msghdr.msg_controllen = cmsg_buf.0.len() as _;

    let ret = loop {
        let r = unsafe { libc::recvmsg(sock, &mut msghdr, libc::MSG_CMSG_CLOEXEC) };
        if r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break r;
    };

    if ret == 0 {
        return Ok(Some(None));
    }
    if ret < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EAGAIN) {
            return Ok(None);
        }
        return Err(err);
    }
    if ret as usize != payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("partial recvmsg ({ret}/{})", payload.len()),
        ));
    }

    let mut received_fd: Option<OwnedFd> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msghdr);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let mut raw_fd: RawFd = -1;
                ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg),
                    &mut raw_fd as *mut RawFd as *mut u8,
                    std::mem::size_of::<RawFd>(),
                );
                if raw_fd >= 0 {
                    received_fd = Some(OwnedFd::from_raw_fd(raw_fd));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msghdr, cmsg);
        }
    }
    Ok(Some(Some(received_fd)))
}

pub fn send_client_fd_to_server(
    sock: RawFd,
    tid: u32,
    client_fd_num: i32,
    unix_fd: Option<RawFd>,
) -> io::Result<()> {
    let mut payload = [0u8; 8];
    payload[0..4].copy_from_slice(&tid.to_ne_bytes());
    payload[4..8].copy_from_slice(&client_fd_num.to_ne_bytes());
    send_fd_msg(sock, &payload, unix_fd)
}

#[allow(clippy::type_complexity)]
pub fn recv_client_fd_from_client(
    sock: RawFd,
) -> io::Result<Option<Option<(SendFd, Option<OwnedFd>)>>> {
    let mut payload = [0u8; 8];
    match recv_fd_msg(sock, &mut payload)? {
        None => Ok(None),
        Some(None) => Ok(Some(None)),
        Some(Some(fd_opt)) => {
            let tid = u32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let fd = i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
            Ok(Some(Some((SendFd { tid, fd }, fd_opt))))
        }
    }
}

pub fn send_server_fd_to_client(
    sock: RawFd,
    handle: u32,
    unix_fd: Option<RawFd>,
) -> io::Result<()> {
    let payload = handle.to_ne_bytes();
    send_fd_msg(sock, &payload, unix_fd)
}

#[allow(clippy::type_complexity)]
pub fn recv_server_fd_from_server(
    sock: RawFd,
) -> io::Result<Option<Option<(u32, Option<OwnedFd>)>>> {
    let mut payload = [0u8; 4];
    match recv_fd_msg(sock, &mut payload)? {
        None => Ok(None),
        Some(None) => Ok(Some(None)),
        Some(Some(fd_opt)) => {
            let handle = u32::from_ne_bytes(payload);
            Ok(Some(Some((handle, fd_opt))))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn request_reply_pipe_roundtrip() {
        let (r, w) = create_pipe_cloexec().unwrap();
        let mut req = RawRequest::zeroed();
        req.write_i32(0, 254);
        req.write_u32(4, 5);
        req.write_u32(8, 16);
        req.data = b"hello".to_vec();
        write_raw_request(w.as_raw_fd(), &req).unwrap();

        let got = read_raw_request(r.as_raw_fd()).unwrap().unwrap();
        assert_eq!(got.req_code_raw(), 254);
        assert_eq!(got.request_size(), 5);
        assert_eq!(got.reply_max_size(), 16);
        assert_eq!(got.data, b"hello");

        let mut reply = RawReply::zeroed();
        reply.set_error(0);
        reply.set_reply_size(3);
        reply.write_u32(8, 42);
        reply.data = b"abc".to_vec();
        write_raw_reply(w.as_raw_fd(), &reply).unwrap();

        let got_r = read_raw_reply(r.as_raw_fd()).unwrap().unwrap();
        assert_eq!(got_r.error(), 0);
        assert_eq!(got_r.read_u32(8), 42);
        assert_eq!(got_r.data, b"abc");
    }

    #[test]
    fn scm_rights_fd_relay_roundtrip() {
        let (a, b) = create_unix_socketpair().unwrap();
        let (pr, pw) = create_pipe_cloexec().unwrap();
        send_client_fd_to_server(a.as_raw_fd(), 7, 13, Some(pw.as_raw_fd())).unwrap();
        let (meta, recv_fd) = recv_client_fd_from_client(b.as_raw_fd())
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(meta, SendFd { tid: 7, fd: 13 });
        let relayed = recv_fd.expect("expected SCM_RIGHTS fd");
        write_all_fd(relayed.as_raw_fd(), b"ok").unwrap();
        let mut buf = [0u8; 2];
        assert!(read_exact_fd(pr.as_raw_fd(), &mut buf).unwrap());
        assert_eq!(&buf, b"ok");
    }
}
