//! Request/response protocol over a [`Channel`]. Every request names the
//! action it wants (and an amount, for money actions), and the server
//! authorises it against the caller's verified chain and its own policy
//! before any handler code runs.

use crate::channel::Channel;
use crate::enc::{Reader, Writer};
use crate::error::{Error, Result};
use crate::grant::Verified;
use crate::policy::TrustPolicy;
use std::io::{ErrorKind, Read, Write};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub action: String,
    pub amount: Option<u64>,
    pub body: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    Denied,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: Status,
    pub body: Vec<u8>,
}

impl Request {
    pub fn new(action: &str, amount: Option<u64>, body: &[u8]) -> Self {
        Self {
            action: action.to_string(),
            amount,
            body: body.to_vec(),
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_tag(b"tm/v1/request");
        w.str(&self.action)
            .opt(self.amount, |w, a| {
                w.u64(a);
            })
            .bytes(&self.body);
        w.finish()
    }

    fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::expect_tag(b, b"tm/v1/request")?;
        let req = Self {
            action: r.str()?,
            amount: r.opt(|r| r.u64())?,
            body: r.bytes()?.to_vec(),
        };
        r.finish()?;
        Ok(req)
    }
}

impl Response {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_tag(b"tm/v1/response");
        w.u8(match self.status {
            Status::Ok => 0,
            Status::Denied => 1,
            Status::Failed => 2,
        })
        .bytes(&self.body);
        w.finish()
    }

    fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::expect_tag(b, b"tm/v1/response")?;
        let status = match r.u8()? {
            0 => Status::Ok,
            1 => Status::Denied,
            2 => Status::Failed,
            _ => return Err(Error::decode("bad response status")),
        };
        let resp = Self {
            status,
            body: r.bytes()?.to_vec(),
        };
        r.finish()?;
        Ok(resp)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

impl<S: Read + Write> Channel<S> {
    pub fn call(&mut self, req: &Request) -> Result<Response> {
        self.send(&req.encode())?;
        Response::decode(&self.recv()?)
    }
}

fn is_eof(e: &Error) -> bool {
    matches!(e, Error::Io(io) if matches!(io.kind(), ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe))
}

/// Serve requests until the peer hangs up. `handler` decides everything,
/// including authorisation (used by the issuer, whose rules are its own).
pub fn serve_with<S, F>(chan: &mut Channel<S>, mut handler: F) -> Result<()>
where
    S: Read + Write,
    F: FnMut(&Verified, &Request) -> (Status, Vec<u8>),
{
    loop {
        let raw = match chan.recv() {
            Ok(r) => r,
            Err(e) if is_eof(&e) => return Ok(()),
            Err(e) => return Err(e),
        };
        let (status, body) = match Request::decode(&raw) {
            Ok(req) => handler(&chan.peer, &req),
            Err(e) => (Status::Failed, e.message().into_bytes()),
        };
        chan.send(&Response { status, body }.encode())?;
    }
}

/// Serve requests, authorising each one with `policy` first. The handler
/// only sees requests the caller is allowed to make.
pub fn serve<S, F>(chan: &mut Channel<S>, policy: &TrustPolicy, mut handler: F) -> Result<()>
where
    S: Read + Write,
    F: FnMut(&Verified, &Request) -> std::result::Result<Vec<u8>, String>,
{
    serve_with(chan, |peer, req| {
        match policy.authorize(peer, &req.action, req.amount, now()) {
            Err(e) => (Status::Denied, e.message().into_bytes()),
            Ok(()) => match handler(peer, req) {
                Ok(b) => (Status::Ok, b),
                Err(m) => (Status::Failed, m.into_bytes()),
            },
        }
    })
}

/// Unix seconds.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
