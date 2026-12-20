//! Plugins in files of their own: `announce` is `plugins/libannounce.so` on Linux and `plugins/announce.dll` on
//! Windows. What passes between Iris and the file is in the `iris-plugin` crate (`plugin-api/src/abi.rs`).

use std::{
    env::consts::{DLL_PREFIX, DLL_SUFFIX},
    ffi::c_void,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use iris_plugin::{
    abi::{self, direction_code, Bytes, Entry, Given, Table},
    Actions, CallResponse, Direction, Message, Plugin, ResponseActions,
};
use serde_json::Value;

const FOLDER: &str = "plugins";

/// Where the files are when no option says so: `plugins` beside the program.
pub fn default_folder() -> PathBuf {
    let program = std::env::current_exe().unwrap_or_default();
    program.with_file_name(FOLDER)
}

/// The file of the plugin `name`, or `None` when it cannot be the name of one.
pub fn path_of(folder: &Path, name: &str) -> Option<PathBuf> {
    let is_name = |c: char| c.is_ascii_alphanumeric() || "-_".contains(c);
    (!name.is_empty() && name.chars().all(is_name))
        .then(|| folder.join(format!("{DLL_PREFIX}{name}{DLL_SUFFIX}")))
}

struct FilePlugin {
    table: &'static Table,
    made: *mut c_void,
}

// `Plugin` asks every plugin for `Send`, so the one in the file has it, and `made` is used by nobody else.
unsafe impl Send for FilePlugin {}

/// Makes the plugin in `file` from its settings. This runs the file's code.
pub fn load(file: &Path, config: &Value) -> Result<Box<dyn Plugin>, String> {
    let in_file = |error: String| format!("{}: {error}", file.display());
    // A full path: otherwise the system looks for the file in folders of its own.
    let full = std::path::absolute(file).map_err(|e| in_file(e.to_string()))?;
    let table = unsafe {
        let library = libloading::Library::new(full).map_err(|e| in_file(e.to_string()))?;
        let entry = library
            .get::<Entry>(abi::ENTRY)
            .map_err(|_| in_file("not an Iris plugin".into()))?;
        let table = entry();
        // The version can be read whatever the rest of the table is.
        let version = *table.cast::<u32>();
        if version != abi::VERSION {
            return Err(in_file(format!(
                "made for version {version} of Iris's plugin interface, and this Iris has version {}",
                abi::VERSION
            )));
        }
        // It stays in memory for good, so the table does too, and no thread of the plugin loses its code.
        std::mem::forget(library);
        &*table
    };
    let mut given = Given::default();
    let (emit, context) = given.receiver();
    let made = (table.create)(Bytes::new(config.to_string().as_bytes()), emit, context);
    if made.is_null() {
        return Err(given.error());
    }
    Ok(Box::new(FilePlugin { table, made }))
}

/// Whether the plugin said yes. Its panic goes on here, without the message, which its side has printed.
fn answer(code: u8) -> bool {
    if code == abi::PANICKED {
        std::panic::resume_unwind(Box::new(()));
    }
    code == abi::YES
}

impl Drop for FilePlugin {
    fn drop(&mut self) {
        unsafe { (self.table.destroy)(self.made) }
    }
}

// In each call `made` is what `create` of the same table made, and `&mut self` or Iris's lock keeps others away.
impl Plugin for FilePlugin {
    fn wants(&self, direction: Direction, id: u32) -> bool {
        answer(unsafe { (self.table.wants)(self.made, direction_code(direction), id) })
    }

    fn on_message(&mut self, message: &Message, actions: &mut Actions) {
        let mut given = Given::default();
        let (emit, context) = given.receiver();
        answer(unsafe {
            (self.table.on_message)(
                self.made,
                message.client.into(),
                direction_code(message.direction),
                message.id,
                Bytes::new(message.payload),
                emit,
                context,
            )
        });
        given.actions(actions);
    }

    fn wants_call(&self, path: &str) -> bool {
        answer(unsafe { (self.table.wants_call)(self.made, Bytes::new(path.as_bytes())) })
    }

    fn on_response(&mut self, response: &CallResponse, actions: &mut ResponseActions) {
        let mut given = Given::default();
        let (emit, context) = given.receiver();
        answer(unsafe {
            (self.table.on_response)(
                self.made,
                response.client.into(),
                Bytes::new(response.path.as_bytes()),
                Bytes::new(response.message),
                emit,
                context,
            )
        });
        given.response_actions(actions);
    }

    fn on_session_end(&mut self, client: SocketAddr) {
        answer(unsafe { (self.table.on_session_end)(self.made, client.into()) });
    }
}
