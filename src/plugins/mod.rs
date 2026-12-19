//! The plugins that come with Iris.

pub mod limiter;

use crate::plugin::PluginKind;

/// Every plugin in this module, for `iris::run`.
pub fn bundled() -> Vec<PluginKind> {
    vec![limiter::kind()]
}
