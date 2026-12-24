const A: &str = "Candor is 100% \
                 secure";
const B: &str = "Candor is un\
                 hackable";
const C: &str = "Candor is 100%\nsecure";

const D: &str = "Candor is un\u{ad}hackable";
const E: &str = concat!("100% ", "secure");
/// Candor is perfectly
/// anonymous.
const F: &str = "";
