//! The browser app, compiled into the binary: plain HTML, CSS and ES modules, no build step. Each file is served
//! with its content type and a strong `ETag` (browsers revalidate, so a new binary's pages load at once).

use std::sync::OnceLock;

use sha2::{Digest, Sha256};

/// One static file.
#[derive(Debug)]
pub struct Asset {
    /// The URL path, e.g. `/assets/app.css`.
    pub path: &'static str,
    pub content_type: &'static str,
    pub body: &'static [u8],
}

macro_rules! asset {
    ($path:literal, $file:literal, $ctype:literal) => {
        Asset {
            path: $path,
            content_type: $ctype,
            body: include_bytes!(concat!("../assets/", $file)),
        }
    };
}

/// Every file of the app; `/` is the page.
pub static ASSETS: &[Asset] = &[
    asset!("/", "index.html", "text/html; charset=utf-8"),
    asset!("/assets/app.css", "app.css", "text/css; charset=utf-8"),
    asset!(
        "/assets/editor.css",
        "editor.css",
        "text/css; charset=utf-8"
    ),
    asset!("/assets/favicon.svg", "favicon.svg", "image/svg+xml"),
    asset!(
        "/assets/js/app.js",
        "js/app.js",
        "text/javascript; charset=utf-8"
    ),
    asset!(
        "/assets/js/api.js",
        "js/api.js",
        "text/javascript; charset=utf-8"
    ),
    asset!(
        "/assets/js/dom.js",
        "js/dom.js",
        "text/javascript; charset=utf-8"
    ),
    asset!(
        "/assets/js/mesh.js",
        "js/mesh.js",
        "text/javascript; charset=utf-8"
    ),
    asset!(
        "/assets/js/panels.js",
        "js/panels.js",
        "text/javascript; charset=utf-8"
    ),
    asset!(
        "/assets/js/diag.js",
        "js/diag.js",
        "text/javascript; charset=utf-8"
    ),
    asset!(
        "/assets/js/lookup.js",
        "js/lookup.js",
        "text/javascript; charset=utf-8"
    ),
    asset!(
        "/assets/js/pages.js",
        "js/pages.js",
        "text/javascript; charset=utf-8"
    ),
    asset!(
        "/assets/js/editor.js",
        "js/editor.js",
        "text/javascript; charset=utf-8"
    ),
    asset!(
        "/assets/js/forms.js",
        "js/forms.js",
        "text/javascript; charset=utf-8"
    ),
    asset!(
        "/assets/js/linkgraph.js",
        "js/linkgraph.js",
        "text/javascript; charset=utf-8"
    ),
    asset!(
        "/assets/js/diffview.js",
        "js/diffview.js",
        "text/javascript; charset=utf-8"
    ),
    asset!(
        "/assets/js/history.js",
        "js/history.js",
        "text/javascript; charset=utf-8"
    ),
];

/// The file served at `path`.
pub fn find(path: &str) -> Option<(&'static Asset, &'static str)> {
    let i = ASSETS.iter().position(|a| a.path == path)?;
    Some((&ASSETS[i], etags()[i].as_str()))
}

/// `"<first 16 bytes of SHA-256, hex>"` per asset, in [`ASSETS`] order.
fn etags() -> &'static [String] {
    static ETAGS: OnceLock<Vec<String>> = OnceLock::new();
    ETAGS.get_or_init(|| {
        ASSETS
            .iter()
            .map(|a| format!("\"{}\"", hex::encode(&Sha256::digest(a.body)[..16])))
            .collect()
    })
}

/// The JavaScript content type.
pub const JAVASCRIPT: &str = "text/javascript; charset=utf-8";

#[cfg(test)]
mod tests {
    use super::*;

    fn text(path: &str) -> &'static str {
        std::str::from_utf8(find(path).expect(path).0.body).expect("utf-8")
    }

    /// Paths in `text` after each `marker` up to the closing quote.
    fn refs(text: &str, marker: &str) -> Vec<String> {
        text.match_indices(marker)
            .map(|(i, _)| {
                let rest = &text[i + marker.len()..];
                rest[..rest.find('"').expect("closing quote")].to_string()
            })
            .collect()
    }

    #[test]
    fn every_file_the_page_and_its_modules_reference_is_served_with_its_type() {
        let page = text("/");
        let mut wanted: Vec<String> = refs(page, "src=\"");
        // In-page links (`#/mesh`) are routes, not files.
        wanted.extend(
            refs(page, "href=\"")
                .into_iter()
                .filter(|r| !r.starts_with('#')),
        );
        assert!(
            wanted.iter().any(|p| p == "/assets/js/app.js"),
            "{wanted:?}"
        );
        assert!(wanted.iter().any(|p| p == "/assets/app.css"), "{wanted:?}");
        for a in ASSETS.iter().filter(|a| a.path.ends_with(".js")) {
            let js = std::str::from_utf8(a.body).expect("utf-8");
            for module in refs(js, "from \"./") {
                wanted.push(format!("/assets/js/{module}"));
            }
        }
        for path in &wanted {
            let (asset, etag) = find(path).unwrap_or_else(|| panic!("{path} is not served"));
            let want = match path.rsplit('.').next() {
                Some("js") => JAVASCRIPT,
                Some("css") => "text/css; charset=utf-8",
                Some("svg") => "image/svg+xml",
                other => panic!("unexpected file type {other:?}"),
            };
            assert_eq!(asset.content_type, want, "{path}");
            assert!(etag.starts_with('"') && etag.len() == 34, "{etag}");
        }
        // Every module is used.
        for a in ASSETS.iter().filter(|a| a.path.ends_with(".js")) {
            assert!(
                wanted.iter().any(|w| w == a.path),
                "{} is never loaded",
                a.path
            );
        }
    }

    /// The Features form names and explains every switch of `[features]`, so a feature added to the config needs its
    /// label and help in `forms.js` too.
    #[test]
    fn the_features_form_describes_every_feature() {
        let forms = text("/assets/js/forms.js");
        let start = forms
            .find("\n  features: [")
            .expect("a features entry in SPECS");
        let spec = &forms[start..start + forms[start..].find("\n  ],").expect("end of the entry")];
        let features = serde_json::to_value(ircu3_core::netconfig::NetFeatures::default())
            .expect("features as JSON");
        let names: Vec<&String> = features.as_object().expect("a table").keys().collect();
        assert!(!names.is_empty());
        for name in names {
            let at = spec
                .find(&format!("{{name: \"{name}\", label: \""))
                .unwrap_or_else(|| panic!("features.{name} has no field in the form"));
            let line = &spec[at..at + spec[at..].find('\n').unwrap_or(spec.len() - at)];
            assert!(line.contains("type: \"bool\""), "{line}");
            assert!(
                line.contains("help: \""),
                "features.{name} has no help: {line}"
            );
        }
    }

    #[test]
    fn the_app_has_no_inline_code_and_no_outside_references() {
        for a in ASSETS {
            let Ok(body) = std::str::from_utf8(a.body) else {
                continue;
            };
            for external in ["http://", "https://", "//cdn", "@import"] {
                // The SVG namespace is the one URL allowed.
                let hits = body
                    .match_indices(external)
                    .filter(|(i, _)| !body[*i..].starts_with("http://www.w3.org/"))
                    .count();
                assert_eq!(hits, 0, "{} references {external}", a.path);
            }
        }
        let page = text("/");
        assert!(!page.contains("<script>"), "inline script");
        assert!(!page.contains("style=\""), "inline style");
        let handler = page.match_indices(" on").any(|(i, _)| {
            let rest = &page[i + 3..];
            let name = rest.bytes().take_while(u8::is_ascii_lowercase).count();
            name > 0 && rest[name..].starts_with('=')
        });
        assert!(!handler, "inline event handler");
        for a in ASSETS.iter().filter(|a| a.path.ends_with(".js")) {
            let js = std::str::from_utf8(a.body).expect("utf-8");
            assert!(!js.contains("eval("), "{}", a.path);
            assert!(!js.contains("new Function"), "{}", a.path);
            assert!(
                !js.contains("style=\\\""),
                "{}: inline style attribute",
                a.path
            );
        }
    }
}
