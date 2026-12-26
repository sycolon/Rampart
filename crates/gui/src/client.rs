//! The window's side of the conversation with the administrator helper.
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;

use gtk::glib;
use rampart_core::HELPER;
use serde_json::{json, Value};

pub type Reply = Result<Value, String>;
type Done = Box<dyn FnOnce(Reply)>;

enum Back {
    Reply(u64, Reply),
    /// the helper ended; exit code
    Lost(i32),
}

pub struct Client {
    jobs: mpsc::Sender<String>,
    waiting: RefCell<HashMap<u64, Done>>,
    next: Cell<u64>,
}

fn start() -> std::io::Result<Child> {
    let mut c = match std::env::var("RAMPART_HELPER") {
        // for trying the app from its source folder
        Ok(dev) => {
            let mut words = dev.split_whitespace().map(String::from).collect::<Vec<_>>().into_iter();
            let mut c = Command::new(words.next().unwrap_or_default());
            c.args(words);
            c
        }
        Err(_) => {
            let mut c = Command::new("/usr/bin/pkexec");
            c.args([HELPER, "serve"]);
            c
        }
    };
    c.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()
}

fn work(jobs: mpsc::Receiver<String>, back: async_channel::Sender<Back>) {
    let mut proc: Option<(Child, BufReader<std::process::ChildStdout>)> = None;
    while let Ok(job) = jobs.recv() {
        let mut talk = || -> std::io::Result<Value> {
            if proc.is_none() {
                let mut c = start()?;
                let out = c.stdout.take().ok_or(std::io::ErrorKind::BrokenPipe)?;
                proc = Some((c, BufReader::new(out)));
            }
            let (c, out) = proc.as_mut().ok_or(std::io::ErrorKind::BrokenPipe)?;
            let mut pipe = c.stdin.as_ref().ok_or(std::io::ErrorKind::BrokenPipe)?;
            pipe.write_all(job.as_bytes())?;
            let mut line = String::new();
            if out.read_line(&mut line)? == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            Ok(serde_json::from_str(&line)?)
        };
        let msg = match talk() {
            Ok(mut v) => {
                let id = v["id"].as_u64().unwrap_or(0);
                Back::Reply(id, match v["error"].as_str() {
                    Some(e) => Err(e.into()),
                    None => Ok(v["ok"].take()),
                })
            }
            Err(_) => {
                let code = proc.take().and_then(|(mut c, _)| {
                    drop(c.stdin.take());
                    c.wait().ok()?.code()
                });
                while jobs.try_recv().is_ok() {}
                Back::Lost(code.unwrap_or(127))
            }
        };
        if back.send_blocking(msg).is_err() {
            return;
        }
    }
}

impl Client {
    pub fn new() -> Self {
        let (jobs, rx) = mpsc::channel();
        let (tx, back) = async_channel::unbounded();
        std::thread::spawn(move || work(rx, tx));
        glib::spawn_future_local(async move {
            while let Ok(m) = back.recv().await {
                let ui = crate::ui();
                match m {
                    Back::Reply(id, r) => {
                        let done = ui.client.waiting.borrow_mut().remove(&id);
                        if let Some(done) = done {
                            done(r);
                        }
                    }
                    Back::Lost(code) => {
                        ui.client.waiting.borrow_mut().clear();
                        ui.lost(code);
                    }
                }
            }
        });
        Client { jobs, waiting: Default::default(), next: Cell::new(1) }
    }

    pub fn call(&self, op: &str, args: Value, done: impl FnOnce(Reply) + 'static) {
        let id = self.next.replace(self.next.get() + 1);
        self.waiting.borrow_mut().insert(id, Box::new(done));
        let _ = self.jobs.send(format!("{}\n", json!({"id": id, "op": op, "args": args})));
    }

    pub fn busy(&self) -> bool {
        !self.waiting.borrow().is_empty()
    }
}
