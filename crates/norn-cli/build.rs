//! The Windows program brings its VC runtime along, as the window does: a plain
//! Windows has no `vcruntime140.dll`, and the program would not start there.

fn main() {
    static_vcruntime::metabuild();
}
