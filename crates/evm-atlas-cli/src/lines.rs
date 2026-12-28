//! Work on the lines of an input on all cores.

use std::io::{self, BufRead, BufReader};
use std::path::Path;
use std::sync::mpsc::{self, Receiver};

/// A line that is not empty.
pub struct Line {
    /// 0-based position among the lines that are not empty.
    pub index: u64,
    /// 1-based position among all lines, as editors count them.
    pub number: u64,
    /// Bytes, not text: a damaged line must not end the run for all lines behind it.
    pub text: Vec<u8>,
}

/// The answers to all lines in the order of the input, then `None`, or the error that ended the input.
pub type Answers<T> = Receiver<io::Result<Option<Receiver<T>>>>;

/// How many lines per core can be on their way. A slow one holds back the answers to all behind it, and so
/// many can be done meanwhile. The rest of the input waits outside, however long it is.
pub const LINES_PER_CORE: usize = 16;

/// The file at `path`, or stdin for `-`.
pub fn open(path: &Path) -> io::Result<Box<dyn BufRead + Send>> {
    Ok(if path.as_os_str() == "-" {
        Box::new(BufReader::new(io::stdin()))
    } else {
        Box::new(BufReader::new(std::fs::File::open(path)?))
    })
}

/// Answers the lines of `reader` on all cores. Each line is on its way as soon as it is there: a client may
/// wait for the answer to one before it sends the next.
pub fn on_all_cores<T: Send + 'static>(
    mut reader: impl BufRead + Send + 'static,
    answer: impl Fn(Line) -> T + Clone + Send + 'static,
) -> Answers<T> {
    let (answers, in_order) = mpsc::sync_channel(LINES_PER_CORE * rayon::current_num_threads());
    // Nobody waits for this thread. It can be in a `read` that does not return.
    std::thread::spawn(move || {
        let mut index = 0;
        for number in 1.. {
            let mut text = Vec::new();
            match reader.read_until(b'\n', &mut text) {
                Ok(0) => {
                    let _ = answers.send(Ok(None));
                    break;
                }
                Ok(_) if text.trim_ascii().is_empty() => {}
                Ok(_) => {
                    let (done, result) = mpsc::channel();
                    if answers.send(Ok(Some(result))).is_err() {
                        break;
                    }
                    let answer = answer.clone();
                    rayon::spawn(move || {
                        // Nobody waits for it if the client has stopped reading.
                        let _ = done.send(answer(Line {
                            index,
                            number,
                            text,
                        }));
                    });
                    index += 1;
                }
                Err(err) => {
                    let _ = answers.send(Err(err));
                    break;
                }
            }
        }
    });
    in_order
}
