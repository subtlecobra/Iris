//! The `iris` program: the proxy with the plugins that come with it.

fn main() -> Result<(), String> {
    iris::run(iris::plugins::bundled())
}
