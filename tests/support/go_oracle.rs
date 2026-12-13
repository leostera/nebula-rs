//! One line-delimited JSON process per property, including shrink attempts.
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdout, Command, Stdio};

use serde_json::Value;

pub struct GoOracle {
    child: Child,
    output: BufReader<ChildStdout>,
}

impl GoOracle {
    pub fn start(command: &mut Command) -> Self {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start Go reference implementation");
        let output = BufReader::new(child.stdout.take().unwrap());
        Self { child, output }
    }

    pub fn query(&mut self, input: Value) -> Value {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{input}").expect("send Go test case");
        let mut line = String::new();
        self.output.read_line(&mut line).expect("read Go result");
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("invalid Go result {line:?}: {e}"))
    }

    pub fn finish(mut self) {
        drop(self.child.stdin.take());
        // A Go test binary prints a final status line after the last response.
        std::io::copy(&mut self.output, &mut std::io::sink()).unwrap();
        let status = self.child.wait().unwrap();
        assert!(status.success(), "Go helper exited with {status}");
    }
}

impl Drop for GoOracle {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
