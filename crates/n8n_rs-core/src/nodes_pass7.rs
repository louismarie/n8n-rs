use crate::error::EngineError;
use crate::expr::{
    evaluate_value, get_dot_path, number_to_value, value_to_string, ExprContext, ExprRuntimeMeta,
};
use crate::http_client::{
    execute_http_request_with_policy, HttpRequestSpec, HttpSecurityPolicy, RecordedHttpRequest,
};
use crate::nodes::NodeExecOutcome;
use crate::nodes_ext::{exec_csv_node, parse_datetime_utc, stringify_csv};
use crate::nodes_pass3::{make_binary_entry, unzip_bytes, zip_entries, MAX_DECOMPRESSED_BYTES};
use crate::storage::{redact_credential_secrets, CredentialRecord};
use crate::workflow::{OnErrorMode, WorkflowNode};
use base64::Engine as _;
use chrono::{DateTime, Duration, NaiveDate, TimeZone, Timelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Hard cap on XML document input size (10 MiB) to prevent memory exhaustion.
pub const MAX_XML_BYTES: usize = 10 * 1024 * 1024;
/// Hard cap on XML element nesting depth to prevent stack/recursion DoS.
pub const MAX_XML_DEPTH: usize = 128;

// ============================================================================
// 1. Safe Pure-Rust XML DOM Parser (Zero `unsafe`, XXE/Entity-Expansion Safe)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct XmlNode {
    pub tag: String,
    pub local_name: String,
    pub attrs: BTreeMap<String, String>,
    pub text: String,
    pub children: Vec<XmlNode>,
}

impl XmlNode {
    pub fn child_local(&self, local: &str) -> Option<&XmlNode> {
        self.children
            .iter()
            .find(|c| c.local_name.eq_ignore_ascii_case(local))
    }

    pub fn child_exact(&self, tag: &str) -> Option<&XmlNode> {
        self.children
            .iter()
            .find(|c| c.tag.eq_ignore_ascii_case(tag))
    }

    pub fn children_local<'a>(&'a self, local: &'a str) -> impl Iterator<Item = &'a XmlNode> {
        self.children
            .iter()
            .filter(move |c| c.local_name.eq_ignore_ascii_case(local))
    }

    pub fn all_text(&self) -> String {
        if self.children.is_empty() {
            return self.text.clone();
        }
        let mut out = self.text.clone();
        for ch in &self.children {
            out.push_str(&ch.all_text());
        }
        out
    }

    pub fn attr_ci(&self, key: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }
}

fn split_local_name(tag: &str) -> String {
    match tag.rsplit_once(':') {
        Some((_, local)) => local.to_string(),
        None => tag.to_string(),
    }
}

pub(crate) fn escape_xml_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn decode_xml_entities_full(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(rest.get(..amp).unwrap_or(""));
        let after_amp = rest.get(amp + 1..).unwrap_or("");
        if let Some(semi) = after_amp.find(';') {
            if semi <= 12 {
                let ent = after_amp.get(..semi).unwrap_or("");
                let decoded = match ent {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "amp" => Some('&'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some('\u{00A0}'),
                    s if s.starts_with("#x") || s.starts_with("#X") => s
                        .get(2..)
                        .and_then(|hex_s| u32::from_str_radix(hex_s, 16).ok())
                        .and_then(char::from_u32),
                    s if s.starts_with('#') => s
                        .get(1..)
                        .and_then(|dec_s| dec_s.parse::<u32>().ok())
                        .and_then(char::from_u32),
                    _ => None,
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    rest = after_amp.get(semi + 1..).unwrap_or("");
                    continue;
                }
            }
        }
        out.push('&');
        rest = after_amp;
    }
    out.push_str(rest);
    out
}

fn find_xml_tag_end(s: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (idx, ch) in s.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == '>' {
            return Some(idx);
        }
    }
    None
}

fn parse_xml_tag_and_attrs(s: &str) -> (String, BTreeMap<String, String>) {
    let mut attrs = BTreeMap::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i < chars.len() && !chars.get(i).is_some_and(|c| c.is_whitespace()) {
        i += 1;
    }
    let tag: String = chars.get(..i).unwrap_or(&[]).iter().collect();

    while i < chars.len() {
        while i < chars.len() && chars.get(i).is_some_and(|c| c.is_whitespace()) {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let key_start = i;
        while i < chars.len() && !chars.get(i).is_some_and(|c| c.is_whitespace() || *c == '=') {
            i += 1;
        }
        let key: String = chars.get(key_start..i).unwrap_or(&[]).iter().collect();
        while i < chars.len() && chars.get(i).is_some_and(|c| c.is_whitespace()) {
            i += 1;
        }
        let val = if chars.get(i) == Some(&'=') {
            i += 1;
            while i < chars.len() && chars.get(i).is_some_and(|c| c.is_whitespace()) {
                i += 1;
            }
            if let Some(&q @ ('"' | '\'')) = chars.get(i) {
                i += 1;
                let v_start = i;
                while i < chars.len() && chars.get(i) != Some(&q) {
                    i += 1;
                }
                let raw: String = chars.get(v_start..i).unwrap_or(&[]).iter().collect();
                if i < chars.len() {
                    i += 1;
                }
                decode_xml_entities_full(&raw)
            } else {
                let v_start = i;
                while i < chars.len() && !chars.get(i).is_some_and(|c| c.is_whitespace()) {
                    i += 1;
                }
                let raw: String = chars.get(v_start..i).unwrap_or(&[]).iter().collect();
                decode_xml_entities_full(&raw)
            }
        } else {
            String::new()
        };
        if !key.is_empty() {
            attrs.insert(key, val);
        }
    }
    (tag, attrs)
}

pub(crate) fn parse_xml_document(xml: &str) -> Result<XmlNode, String> {
    if xml.len() > MAX_XML_BYTES {
        return Err(format!("XML document exceeds {MAX_XML_BYTES} byte limit"));
    }
    let xml_clean = xml.strip_prefix('\u{FEFF}').unwrap_or(xml);
    // Reject DOCTYPE ENTITY declarations (XXE / Billion Laughs protection)
    if xml_clean.contains("<!ENTITY") || xml_clean.contains("<!entity") {
        return Err("XML DOCTYPE ENTITY declarations are forbidden for security (XXE/billion-laughs protection)".into());
    }

    let mut pos = 0usize;
    let mut stack: Vec<XmlNode> = Vec::new();
    let mut roots: Vec<XmlNode> = Vec::new();

    while pos < xml_clean.len() {
        let rest = xml_clean.get(pos..).unwrap_or("");
        if let Some(lt) = rest.find('<') {
            if lt > 0 {
                let text = decode_xml_entities_full(rest.get(..lt).unwrap_or(""));
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&text);
                }
                pos += lt;
            }
            let tag_rest = xml_clean.get(pos..).unwrap_or("");
            if tag_rest.starts_with("<![CDATA[") {
                if let Some(end) = tag_rest.find("]]>") {
                    let cdata = tag_rest.get(9..end).unwrap_or("");
                    if let Some(top) = stack.last_mut() {
                        top.text.push_str(cdata);
                    }
                    pos += end + 3;
                    continue;
                }
                return Err("unterminated CDATA section in XML".into());
            }
            if tag_rest.starts_with("<!--") {
                if let Some(end) = tag_rest.find("-->") {
                    pos += end + 3;
                    continue;
                }
                return Err("unterminated XML comment".into());
            }
            if tag_rest.starts_with("<?") {
                if let Some(end) = tag_rest.find("?>") {
                    pos += end + 2;
                    continue;
                }
                return Err("unterminated XML processing instruction".into());
            }
            if tag_rest.starts_with("<!") {
                if let Some(end) = tag_rest.find('>') {
                    pos += end + 1;
                    continue;
                }
                return Err("unterminated XML declaration".into());
            }
            let Some(gt) = find_xml_tag_end(tag_rest) else {
                return Err("unterminated XML tag".into());
            };
            let inside = tag_rest.get(1..gt).unwrap_or("").trim();
            pos += gt + 1;

            if inside.is_empty() {
                return Err("empty XML tag '<>'".into());
            }

            if let Some(close_name) = inside.strip_prefix('/') {
                let close_tag = close_name.trim();
                let popped = stack
                    .pop()
                    .ok_or_else(|| format!("unexpected closing XML tag </{close_tag}>"))?;
                if popped.tag != close_tag {
                    return Err(format!(
                        "mismatched XML tag: expected </{}>, got </{close_tag}>",
                        popped.tag
                    ));
                }
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(popped);
                } else {
                    roots.push(popped);
                }
            } else {
                let self_closing = inside.ends_with('/');
                let clean = inside.trim_end_matches('/').trim();
                let (tag, attrs) = parse_xml_tag_and_attrs(clean);
                if tag.is_empty() {
                    return Err("malformed XML opening tag with empty name".into());
                }
                let local_name = split_local_name(&tag);
                let elem = XmlNode {
                    tag,
                    local_name,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                };
                if self_closing {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(elem);
                    } else {
                        roots.push(elem);
                    }
                } else {
                    if stack.len() >= MAX_XML_DEPTH {
                        return Err(format!(
                            "XML nesting depth exceeds maximum limit ({MAX_XML_DEPTH})"
                        ));
                    }
                    stack.push(elem);
                }
            }
        } else {
            let tail = rest.trim();
            if !tail.is_empty() {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&decode_xml_entities_full(rest));
                }
            }
            break;
        }
    }

    if let Some(unclosed) = stack.last() {
        return Err(format!("unclosed XML element <{}>", unclosed.tag));
    }

    roots
        .into_iter()
        .next()
        .ok_or_else(|| "XML document contains no root element".to_string())
}

// ============================================================================
// 2. RSS 2.0 & Atom 1.0 Feed Reader (`n8n-nodes-base.rssFeedRead`)
// ============================================================================

/// Enclosure / media attachment parsed from an RSS 2.0 or Atom 1.0 item.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeedEnclosure {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// Normalized feed entry produced from RSS 2.0 `<item>` or Atom 1.0 `<entry>`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FeedItem {
    pub title: String,
    pub link: String,
    pub pub_date: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iso_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator: Option<String>,
    pub content: String,
    pub content_snippet: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosure: Option<FeedEnclosure>,
}

/// Parsed RSS 2.0 or Atom 1.0 feed document.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ParsedFeed {
    pub format: String,
    pub title: String,
    pub link: String,
    pub description: String,
    pub items: Vec<FeedItem>,
}

fn strip_html_tags_to_snippet(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        if ch == '<' {
            in_tag = true;
            if !out.ends_with(' ') && !out.is_empty() {
                out.push(' ');
            }
        } else if ch == '>' {
            in_tag = false;
        } else if !in_tag {
            out.push(ch);
        }
    }
    let decoded = decode_xml_entities_full(&out);
    decoded.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn normalize_feed_iso_date(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(t) {
        return Some(
            dt.with_timezone(&Utc)
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        );
    }
    parse_datetime_utc(t).map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

/// Parses an RSS 2.0 or Atom 1.0 XML feed into normalized items and feed metadata.
/// Handles CDATA sections, XML namespaces (`dc:creator`, `content:encoded`, `media:content`),
/// RFC 2822 / ISO-8601 date normalization, enclosures, and rejects XXE/malformed XML cleanly.
pub fn parse_rss_or_atom_feed(xml: &str, node_name: &str) -> Result<ParsedFeed, EngineError> {
    let root = parse_xml_document(xml).map_err(|msg| EngineError::NodeExecutionFailed {
        node: node_name.to_string(),
        message: format!("RSS/Atom XML parse error: {msg}"),
    })?;

    let root_local = root.local_name.to_ascii_lowercase();
    if root_local == "rss" || root_local == "rdf" {
        let channel = root.child_local("channel").unwrap_or(&root);
        let feed_title = channel
            .child_local("title")
            .map(|n| n.all_text().trim().to_string())
            .unwrap_or_default();
        let feed_link = channel
            .child_local("link")
            .map(|n| n.all_text().trim().to_string())
            .unwrap_or_default();
        let feed_desc = channel
            .child_local("description")
            .map(|n| n.all_text().trim().to_string())
            .unwrap_or_default();

        let item_nodes: Vec<&XmlNode> = if channel.children_local("item").next().is_some() {
            channel.children_local("item").collect()
        } else {
            root.children_local("item").collect()
        };

        let mut items = Vec::with_capacity(item_nodes.len());
        for it in item_nodes {
            let title = it
                .child_local("title")
                .map(|n| n.all_text().trim().to_string())
                .unwrap_or_default();
            let link = it
                .child_local("link")
                .map(|n| {
                    let t = n.all_text().trim().to_string();
                    if t.is_empty() {
                        n.attr_ci("href").unwrap_or("").trim().to_string()
                    } else {
                        t
                    }
                })
                .unwrap_or_default();
            let pub_date = it
                .child_local("pubDate")
                .or_else(|| it.child_exact("dc:date"))
                .or_else(|| it.child_local("date"))
                .map(|n| n.all_text().trim().to_string())
                .unwrap_or_default();
            let iso_date = normalize_feed_iso_date(&pub_date);
            let creator = it
                .child_exact("dc:creator")
                .or_else(|| it.child_local("creator"))
                .or_else(|| it.child_local("author"))
                .map(|n| n.all_text().trim().to_string())
                .filter(|s| !s.is_empty());
            let content = it
                .child_exact("content:encoded")
                .or_else(|| it.child_local("encoded"))
                .or_else(|| it.child_local("description"))
                .map(|n| n.all_text().trim().to_string())
                .unwrap_or_default();
            let content_snippet = strip_html_tags_to_snippet(&content);
            let guid = it
                .child_local("guid")
                .map(|n| n.all_text().trim().to_string())
                .filter(|s| !s.is_empty());
            let categories: Vec<String> = it
                .children_local("category")
                .map(|n| n.all_text().trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let enclosure = it
                .child_local("enclosure")
                .or_else(|| it.child_exact("media:content"))
                .and_then(|enc| {
                    let url = enc.attr_ci("url")?.trim().to_string();
                    if url.is_empty() {
                        return None;
                    }
                    Some(FeedEnclosure {
                        url,
                        length: enc
                            .attr_ci("length")
                            .or_else(|| enc.attr_ci("fileSize"))
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                        mime_type: enc
                            .attr_ci("type")
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                    })
                });

            items.push(FeedItem {
                title,
                link,
                pub_date,
                iso_date,
                creator,
                content,
                content_snippet,
                guid,
                categories,
                enclosure,
            });
        }

        return Ok(ParsedFeed {
            format: "rss".to_string(),
            title: feed_title,
            link: feed_link,
            description: feed_desc,
            items,
        });
    }

    if root_local == "feed" {
        let feed_title = root
            .child_local("title")
            .map(|n| n.all_text().trim().to_string())
            .unwrap_or_default();
        let feed_link = select_atom_link(&root);
        let feed_desc = root
            .child_local("subtitle")
            .or_else(|| root.child_local("tagline"))
            .map(|n| n.all_text().trim().to_string())
            .unwrap_or_default();

        let mut items = Vec::new();
        for entry in root.children_local("entry") {
            let title = entry
                .child_local("title")
                .map(|n| n.all_text().trim().to_string())
                .unwrap_or_default();
            let link = select_atom_link(entry);
            let pub_date = entry
                .child_local("published")
                .or_else(|| entry.child_local("updated"))
                .map(|n| n.all_text().trim().to_string())
                .unwrap_or_default();
            let iso_date = normalize_feed_iso_date(&pub_date);
            let creator = entry
                .child_local("author")
                .and_then(|a| {
                    a.child_local("name")
                        .map(|n| n.all_text().trim().to_string())
                        .or_else(|| Some(a.all_text().trim().to_string()))
                })
                .filter(|s| !s.is_empty());
            let content = entry
                .child_local("content")
                .or_else(|| entry.child_local("summary"))
                .map(|n| n.all_text().trim().to_string())
                .unwrap_or_default();
            let content_snippet = strip_html_tags_to_snippet(&content);
            let guid = entry
                .child_local("id")
                .map(|n| n.all_text().trim().to_string())
                .filter(|s| !s.is_empty());
            let categories: Vec<String> = entry
                .children_local("category")
                .filter_map(|c| {
                    c.attr_ci("term")
                        .or_else(|| c.attr_ci("label"))
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            let t = c.all_text().trim().to_string();
                            (!t.is_empty()).then_some(t)
                        })
                })
                .collect();
            let enclosure = entry
                .children_local("link")
                .find(|l| {
                    l.attr_ci("rel")
                        .is_some_and(|r| r.eq_ignore_ascii_case("enclosure"))
                })
                .and_then(|l| {
                    let url = l.attr_ci("href")?.trim().to_string();
                    if url.is_empty() {
                        return None;
                    }
                    Some(FeedEnclosure {
                        url,
                        length: l
                            .attr_ci("length")
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                        mime_type: l
                            .attr_ci("type")
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                    })
                });

            items.push(FeedItem {
                title,
                link,
                pub_date,
                iso_date,
                creator,
                content,
                content_snippet,
                guid,
                categories,
                enclosure,
            });
        }

        return Ok(ParsedFeed {
            format: "atom".to_string(),
            title: feed_title,
            link: feed_link,
            description: feed_desc,
            items,
        });
    }

    Err(EngineError::NodeExecutionFailed {
        node: node_name.to_string(),
        message: format!(
            "unsupported feed root element <{}> (expected RSS <rss> or Atom <feed>)",
            root.tag
        ),
    })
}

fn select_atom_link(parent: &XmlNode) -> String {
    let mut fallback: Option<String> = None;
    for l in parent.children_local("link") {
        let rel = l.attr_ci("rel").unwrap_or("alternate");
        let href = l
            .attr_ci("href")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| l.all_text().trim().to_string());
        if href.is_empty() {
            continue;
        }
        if rel.eq_ignore_ascii_case("alternate") {
            return href;
        }
        if fallback.is_none() && !rel.eq_ignore_ascii_case("enclosure") {
            fallback = Some(href);
        }
    }
    fallback.unwrap_or_default()
}

fn feed_item_to_value(feed: &ParsedFeed, item: &FeedItem) -> Value {
    let mut m = Map::new();
    m.insert("title".to_string(), Value::String(item.title.clone()));
    m.insert("link".to_string(), Value::String(item.link.clone()));
    m.insert("pubDate".to_string(), Value::String(item.pub_date.clone()));
    if let Some(ref iso) = item.iso_date {
        m.insert("isoDate".to_string(), Value::String(iso.clone()));
    }
    if let Some(ref creator) = item.creator {
        m.insert("creator".to_string(), Value::String(creator.clone()));
    }
    m.insert("content".to_string(), Value::String(item.content.clone()));
    m.insert(
        "contentSnippet".to_string(),
        Value::String(item.content_snippet.clone()),
    );
    if let Some(ref guid) = item.guid {
        m.insert("guid".to_string(), Value::String(guid.clone()));
    }
    if !item.categories.is_empty() {
        m.insert(
            "categories".to_string(),
            Value::Array(
                item.categories
                    .iter()
                    .map(|c| Value::String(c.clone()))
                    .collect(),
            ),
        );
    }
    if let Some(ref enc) = item.enclosure {
        let mut em = Map::new();
        em.insert("url".to_string(), Value::String(enc.url.clone()));
        if let Some(ref len) = enc.length {
            em.insert("length".to_string(), Value::String(len.clone()));
        }
        if let Some(ref mt) = enc.mime_type {
            em.insert("type".to_string(), Value::String(mt.clone()));
        }
        m.insert("enclosure".to_string(), Value::Object(em));
    }
    m.insert("feedFormat".to_string(), Value::String(feed.format.clone()));
    m.insert("feedTitle".to_string(), Value::String(feed.title.clone()));
    if !feed.link.is_empty() {
        m.insert("feedLink".to_string(), Value::String(feed.link.clone()));
    }
    Value::Object(m)
}

/// Executes `n8n-nodes-base.rssFeedRead` (live HTTP fetch or inline XML).
#[allow(clippy::too_many_arguments)]
pub fn exec_rss_feed_read(
    node: &WorkflowNode,
    items: &[Value],
    node_outputs: &BTreeMap<String, Vec<Vec<Value>>>,
    meta: Option<&ExprRuntimeMeta>,
    credentials: &BTreeMap<String, CredentialRecord>,
    security_policy: &HttpSecurityPolicy,
    max_items: usize,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let on_error = node.effective_on_error();
    let item_limit = params
        .get("limit")
        .or_else(|| params.get("options").and_then(|o| o.get("limit")))
        .and_then(Value::as_u64)
        .map(|n| n as usize);
    let timeout_ms = params
        .get("options")
        .and_then(|o| o.get("timeout"))
        .and_then(Value::as_u64)
        .unwrap_or(15_000);

    let run_items: Vec<Value> = if items.is_empty() {
        vec![Value::Object(Map::new())]
    } else {
        items.to_vec()
    };

    let mut regular_out = Vec::new();
    let mut error_out = Vec::new();
    let mut errors = Vec::new();
    let mut recorded_http = Vec::new();

    for (idx, item) in run_items.iter().enumerate() {
        let ctx = ExprContext::new(item, &run_items, idx, node_outputs, meta);
        let url_opt = params
            .get("url")
            .map(|v| evaluate_value(v, &ctx))
            .transpose()?
            .map(|v| value_to_string(&v))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let xml_res: Result<String, EngineError> = if let Some(ref url) = url_opt {
            let mut headers = BTreeMap::new();
            headers.insert(
                "Accept".to_string(),
                "application/rss+xml, application/atom+xml, application/xml, text/xml".to_string(),
            );
            let spec = HttpRequestSpec {
                method: "GET".to_string(),
                url: url.clone(),
                headers: headers.clone(),
                query: BTreeMap::new(),
                body: None,
                body_json: None,
                timeout_ms,
            };
            let logged_url = redact_credential_secrets(url, credentials);
            match execute_http_request_with_policy(&spec, security_policy) {
                Ok(resp) if resp.status < 400 => {
                    recorded_http.push(RecordedHttpRequest {
                        node_name: node.name.clone(),
                        item_index: idx,
                        method: "GET".to_string(),
                        url: logged_url,
                        headers,
                        query: BTreeMap::new(),
                        body: None,
                        status: Some(resp.status),
                        response_body: Some(Value::String(resp.body_text.clone())),
                        error: None,
                    });
                    Ok(resp.body_text)
                }
                Ok(resp) => {
                    let msg = format!("RSS feed HTTP request failed with status {}", resp.status);
                    recorded_http.push(RecordedHttpRequest {
                        node_name: node.name.clone(),
                        item_index: idx,
                        method: "GET".to_string(),
                        url: logged_url,
                        headers,
                        query: BTreeMap::new(),
                        body: None,
                        status: Some(resp.status),
                        response_body: Some(Value::String(resp.body_text)),
                        error: Some(msg.clone()),
                    });
                    Err(EngineError::NodeExecutionFailed {
                        node: node.name.clone(),
                        message: msg,
                    })
                }
                Err(e) => {
                    let msg = redact_credential_secrets(&e.to_string(), credentials);
                    recorded_http.push(RecordedHttpRequest {
                        node_name: node.name.clone(),
                        item_index: idx,
                        method: "GET".to_string(),
                        url: logged_url,
                        headers,
                        query: BTreeMap::new(),
                        body: None,
                        status: None,
                        response_body: None,
                        error: Some(msg),
                    });
                    Err(e)
                }
            }
        } else {
            let inline =
                if let Some(xml_param) = params.get("xml").or_else(|| params.get("feedXml")) {
                    value_to_string(&evaluate_value(xml_param, &ctx)?)
                } else {
                    item.get("xml")
                        .or_else(|| item.get("feed"))
                        .or_else(|| item.get("data"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string()
                };
            if inline.trim().is_empty() {
                Err(EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: "rssFeedRead requires 'url' or inline XML ('xml' / item.xml)".into(),
                })
            } else {
                Ok(inline)
            }
        };

        let parsed_res = xml_res.and_then(|xml| parse_rss_or_atom_feed(&xml, &node.name));
        match parsed_res {
            Ok(feed) => {
                let iter_items = match item_limit {
                    Some(lim) => feed.items.iter().take(lim).collect::<Vec<_>>(),
                    None => feed.items.iter().collect::<Vec<_>>(),
                };
                for fi in iter_items {
                    if regular_out.len() >= max_items {
                        return Err(EngineError::MaxItemsExceeded {
                            max_items,
                            actual_items: regular_out.len().saturating_add(1),
                            node: node.name.clone(),
                        });
                    }
                    regular_out.push(feed_item_to_value(&feed, fi));
                }
            }
            Err(err) => {
                if matches!(
                    err,
                    EngineError::SsrfBlocked { .. } | EngineError::HttpResponseLimitExceeded { .. }
                ) && matches!(on_error, OnErrorMode::StopWorkflow)
                {
                    return Err(err);
                }
                let msg = redact_credential_secrets(&err.to_string(), credentials);
                match on_error {
                    OnErrorMode::StopWorkflow => return Err(err),
                    OnErrorMode::ContinueRegularOutput => {
                        regular_out.push(json!({ "error": msg }));
                        errors.push((Some(idx), msg));
                    }
                    OnErrorMode::ContinueErrorOutput => {
                        error_out.push(json!({ "error": msg }));
                        errors.push((Some(idx), msg));
                    }
                }
            }
        }
    }

    let outputs = if matches!(on_error, OnErrorMode::ContinueErrorOutput) {
        vec![regular_out, error_out]
    } else {
        vec![regular_out]
    };

    Ok(NodeExecOutcome {
        outputs,
        errors,
        http_requests: recorded_http,
        sent_emails: Vec::new(),
        webhook_response: None,
        pending_resume: None,
    })
}

// ============================================================================
// 3. Pure-Rust OOXML `.xlsx` Reader & Writer (`n8n-nodes-base.spreadsheetFile`)
// ============================================================================

/// A single parsed worksheet from an OOXML `.xlsx` workbook.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct XlsxSheet {
    pub name: String,
    pub rows: Vec<Vec<Value>>,
}

/// A parsed OOXML `.xlsx` workbook with deterministic sheet order.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct XlsxWorkbook {
    pub sheets: Vec<XlsxSheet>,
}

/// Neutralizes spreadsheet formula injection (CSV/XLSX DDE/formula execution via leading
/// `=`, `+`, `-`, `@`, `\t`, or `\r`) by prefixing a single quote `'`.
pub fn sanitize_spreadsheet_formula(cell: &str) -> String {
    let first = cell.chars().next();
    if matches!(first, Some('=' | '+' | '-' | '@' | '\t' | '\r')) {
        format!("'{cell}")
    } else {
        cell.to_string()
    }
}

/// Converts a 0-based column index (`0 -> A`, `25 -> Z`, `26 -> AA`) into an Excel column letter.
pub fn col_index_to_excel(mut col: usize) -> String {
    let mut chars = Vec::new();
    loop {
        let rem = col % 26;
        chars.push((b'A' + (rem as u8)) as char);
        if col < 26 {
            break;
        }
        col = (col / 26) - 1;
    }
    chars.reverse();
    chars.into_iter().collect()
}

/// Parses an Excel cell reference like `A1` or `AA42` into `(0-based col, 1-based row)`.
pub fn parse_excel_cell_ref(cell_ref: &str) -> Option<(usize, usize)> {
    let trimmed = cell_ref.trim();
    let split_pos = trimmed.find(|c: char| c.is_ascii_digit())?;
    let col_part = trimmed.get(..split_pos)?;
    let row_part = trimmed.get(split_pos..)?;
    if col_part.is_empty() || !col_part.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let row: usize = row_part.parse().ok()?;
    let mut col: usize = 0;
    for b in col_part.bytes() {
        let val = usize::from(b.to_ascii_uppercase().saturating_sub(b'A')) + 1;
        col = col.checked_mul(26)?.checked_add(val)?;
    }
    col.checked_sub(1).map(|c| (c, row))
}

fn excel_epoch() -> Option<NaiveDate> {
    // Excel 1900 date system: serial 1 = 1900-01-01, serial 60 = fictitious 1900-02-29,
    // so for dates >= 1900-03-01, epoch base is 1899-12-30.
    NaiveDate::from_ymd_opt(1899, 12, 30)
}

/// Converts an ISO-8601 date (`YYYY-MM-DD`) or UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) into an
/// Excel serial date number.
pub fn iso_to_excel_serial(s: &str) -> Option<f64> {
    let t = s.trim();
    let epoch = excel_epoch()?;
    if t.len() == 10 {
        let nd = NaiveDate::parse_from_str(t, "%Y-%m-%d").ok()?;
        let days = nd.signed_duration_since(epoch).num_days();
        if days > 0 {
            return Some(days as f64);
        }
        return None;
    }
    if (t.contains('T') || t.contains('t'))
        && (t.ends_with('Z') || t.contains('+') || t.len() >= 19)
    {
        let dt = DateTime::parse_from_rfc3339(t).ok()?.with_timezone(&Utc);
        let days = dt.date_naive().signed_duration_since(epoch).num_days();
        if days <= 0 {
            return None;
        }
        let secs_in_day = f64::from(dt.hour() * 3600 + dt.minute() * 60 + dt.second()) / 86_400.0;
        let serial = (days as f64) + secs_in_day;
        return Some((serial * 1_000_000.0).round() / 1_000_000.0);
    }
    None
}

/// Converts an Excel serial date number back into an ISO-8601 date (`YYYY-MM-DD`) or
/// UTC RFC3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) when a fractional time component is present.
pub fn excel_serial_to_iso(serial: f64) -> Option<String> {
    if !serial.is_finite() || serial < 1.0 || serial > 2_958_465.0 {
        return None;
    }
    let epoch = excel_epoch()?;
    let whole_days = serial.floor() as i64;
    let frac = (serial - (whole_days as f64)).max(0.0);
    let secs = (frac * 86_400.0).round() as i64;
    let (adj_days, adj_secs) = if secs >= 86_400 {
        (whole_days.saturating_add(1), 0i64)
    } else {
        (whole_days, secs)
    };
    let date = epoch.checked_add_signed(Duration::days(adj_days))?;
    if adj_secs == 0 {
        Some(date.format("%Y-%m-%d").to_string())
    } else {
        let h = (adj_secs / 3600) as u32;
        let m = ((adj_secs % 3600) / 60) as u32;
        let s = (adj_secs % 60) as u32;
        let ndt = date.and_hms_opt(h, m, s)?;
        let dt = Utc.from_utc_datetime(&ndt);
        Some(dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
    }
}

/// Writes a genuine multi-sheet OOXML `.xlsx` workbook (PKZIP + SharedStrings + Styles + Worksheets).
/// Preserves numbers, booleans, dates (Excel serial + style `s="1"`), and strings, with optional
/// formula-injection neutralization (`sanitize_formulas = true`).
pub fn write_xlsx_workbook(
    sheets: &[(String, Vec<Value>)],
    header_row: bool,
    sanitize_formulas: bool,
    detect_dates: bool,
    node_name: &str,
) -> Result<Vec<u8>, EngineError> {
    let effective_sheets: Vec<(String, Vec<Value>)> = if sheets.is_empty() {
        vec![("Sheet1".to_string(), Vec::new())]
    } else {
        sheets.to_vec()
    };

    let mut shared_strings: Vec<String> = Vec::new();
    let mut ss_index: BTreeMap<String, usize> = BTreeMap::new();
    let mut intern_string = |s: String| -> usize {
        if let Some(&idx) = ss_index.get(&s) {
            idx
        } else {
            let idx = shared_strings.len();
            ss_index.insert(s.clone(), idx);
            shared_strings.push(s);
            idx
        }
    };

    let mut worksheet_xmls: Vec<(String, String)> = Vec::with_capacity(effective_sheets.len());

    for (sheet_idx, (raw_name, items)) in effective_sheets.iter().enumerate() {
        let sheet_name = sanitize_sheet_name(raw_name, sheet_idx + 1);
        let mut col_set: BTreeSet<String> = BTreeSet::new();
        for item in items {
            if let Some(obj) = item.as_object() {
                for k in obj.keys() {
                    if k != "binary" {
                        col_set.insert(k.clone());
                    }
                }
            }
        }
        let cols: Vec<String> = col_set.into_iter().collect();

        let mut ws = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
             <worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\
             <sheetData>",
        );

        let mut row_num = 1usize;
        if header_row && !cols.is_empty() {
            ws.push_str(&format!("<row r=\"{row_num}\">"));
            for (c_idx, col_name) in cols.iter().enumerate() {
                let cell_ref = format!("{}{}", col_index_to_excel(c_idx), row_num);
                let safe_h = if sanitize_formulas {
                    sanitize_spreadsheet_formula(col_name)
                } else {
                    col_name.clone()
                };
                let sidx = intern_string(safe_h);
                ws.push_str(&format!("<c r=\"{cell_ref}\" t=\"s\"><v>{sidx}</v></c>"));
            }
            ws.push_str("</row>");
            row_num += 1;
        }

        for item in items {
            ws.push_str(&format!("<row r=\"{row_num}\">"));
            for (c_idx, col_name) in cols.iter().enumerate() {
                let cell_ref = format!("{}{}", col_index_to_excel(c_idx), row_num);
                let val = item.get(col_name).unwrap_or(&Value::Null);
                match val {
                    Value::Null => {}
                    Value::Bool(b) => {
                        let bnum = if *b { 1 } else { 0 };
                        ws.push_str(&format!("<c r=\"{cell_ref}\" t=\"b\"><v>{bnum}</v></c>"));
                    }
                    Value::Number(n) => {
                        ws.push_str(&format!("<c r=\"{cell_ref}\"><v>{n}</v></c>"));
                    }
                    Value::String(s) => {
                        if detect_dates {
                            if let Some(serial) = iso_to_excel_serial(s) {
                                ws.push_str(&format!(
                                    "<c r=\"{cell_ref}\" s=\"1\"><v>{serial}</v></c>"
                                ));
                                continue;
                            }
                        }
                        let safe = if sanitize_formulas {
                            sanitize_spreadsheet_formula(s)
                        } else {
                            s.clone()
                        };
                        let sidx = intern_string(safe);
                        ws.push_str(&format!("<c r=\"{cell_ref}\" t=\"s\"><v>{sidx}</v></c>"));
                    }
                    other => {
                        let raw_str = serde_json::to_string(other).unwrap_or_default();
                        let safe = if sanitize_formulas {
                            sanitize_spreadsheet_formula(&raw_str)
                        } else {
                            raw_str
                        };
                        let sidx = intern_string(safe);
                        ws.push_str(&format!("<c r=\"{cell_ref}\" t=\"s\"><v>{sidx}</v></c>"));
                    }
                }
            }
            ws.push_str("</row>");
            row_num += 1;
        }

        ws.push_str("</sheetData></worksheet>");
        worksheet_xmls.push((sheet_name, ws));
    }

    // Build `[Content_Types].xml`
    let mut content_types = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
         <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
         <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
         <Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
         <Override PartName=\"/xl/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml\"/>\
         <Override PartName=\"/xl/sharedStrings.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml\"/>",
    );
    for i in 1..=worksheet_xmls.len() {
        content_types.push_str(&format!(
            "<Override PartName=\"/xl/worksheets/sheet{i}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>"
        ));
    }
    content_types.push_str("</Types>");

    let root_rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
        <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/>\
        </Relationships>";

    let mut workbook_xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" \
         xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><sheets>",
    );
    let mut wb_rels = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">",
    );
    for (idx, (sheet_name, _)) in worksheet_xmls.iter().enumerate() {
        let id = idx + 1;
        workbook_xml.push_str(&format!(
            "<sheet name=\"{}\" sheetId=\"{id}\" r:id=\"rId{id}\"/>",
            escape_xml_text(sheet_name)
        ));
        wb_rels.push_str(&format!(
            "<Relationship Id=\"rId{id}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{id}.xml\"/>"
        ));
    }
    let styles_rid = worksheet_xmls.len() + 1;
    let ss_rid = worksheet_xmls.len() + 2;
    wb_rels.push_str(&format!(
        "<Relationship Id=\"rId{styles_rid}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>\
         <Relationship Id=\"rId{ss_rid}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings\" Target=\"sharedStrings.xml\"/>\
         </Relationships>"
    ));
    workbook_xml.push_str("</sheets></workbook>");

    // Minimal OOXML styles.xml: xf index 0 = General, xf index 1 = ISO Date (numFmtId 14)
    let styles_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\
        <fonts count=\"1\"><font><sz val=\"11\"/><name val=\"Calibri\"/></font></fonts>\
        <fills count=\"1\"><fill><patternFill patternType=\"none\"/></fill></fills>\
        <borders count=\"1\"><border/></borders>\
        <cellXfs count=\"2\">\
        <xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/>\
        <xf numFmtId=\"14\" fontId=\"0\" fillId=\"0\" borderId=\"0\" applyNumberFormat=\"1\"/>\
        </cellXfs>\
        </styleSheet>";

    let mut ss_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <sst xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" count=\"{}\" uniqueCount=\"{}\">",
        shared_strings.len(),
        shared_strings.len()
    );
    for s in &shared_strings {
        ss_xml.push_str("<si><t xml:space=\"preserve\">");
        ss_xml.push_str(&escape_xml_text(s));
        ss_xml.push_str("</t></si>");
    }
    ss_xml.push_str("</sst>");

    let mut entries: Vec<(String, Vec<u8>)> = vec![
        (
            "[Content_Types].xml".to_string(),
            content_types.into_bytes(),
        ),
        ("_rels/.rels".to_string(), root_rels.as_bytes().to_vec()),
        ("xl/workbook.xml".to_string(), workbook_xml.into_bytes()),
        (
            "xl/_rels/workbook.xml.rels".to_string(),
            wb_rels.into_bytes(),
        ),
        ("xl/styles.xml".to_string(), styles_xml.as_bytes().to_vec()),
        ("xl/sharedStrings.xml".to_string(), ss_xml.into_bytes()),
    ];
    for (idx, (_, ws_xml)) in worksheet_xmls.into_iter().enumerate() {
        entries.push((
            format!("xl/worksheets/sheet{}.xml", idx + 1),
            ws_xml.into_bytes(),
        ));
    }

    zip_entries(&entries, node_name)
}

fn sanitize_sheet_name(raw: &str, fallback_num: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, '\\' | '/' | '?' | '*' | '[' | ']' | ':'))
        .take(31)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        format!("Sheet{fallback_num}")
    } else {
        trimmed.to_string()
    }
}

/// Reads a genuine OOXML `.xlsx` archive into an [`XlsxWorkbook`], enforcing the 16 MiB
/// [`MAX_DECOMPRESSED_BYTES`] zip-bomb cap and supporting multiple sheets, shared strings,
/// inline strings, numeric cells, boolean cells, and Excel serial dates.
pub fn read_xlsx_workbook(bytes: &[u8], node_name: &str) -> Result<XlsxWorkbook, EngineError> {
    if bytes.len() < 4 || bytes.get(..4) != Some(b"PK\x03\x04") {
        return Err(EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: "invalid XLSX archive: missing PKZIP header".into(),
        });
    }

    let entries = unzip_bytes(bytes, node_name).map_err(|e| {
        let msg = e.to_string();
        if msg.contains(&MAX_DECOMPRESSED_BYTES.to_string()) || msg.contains("byte limit") {
            EngineError::NodeExecutionFailed {
                node: node_name.to_string(),
                message: format!(
                    "XLSX zip-bomb rejected: decompressed archive exceeds {MAX_DECOMPRESSED_BYTES} byte (16 MiB) cap"
                ),
            }
        } else {
            e
        }
    })?;

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (name, data) in entries {
        let norm = name.trim_start_matches('/').to_string();
        files.insert(norm, data);
    }

    // 1. Parse shared strings (`xl/sharedStrings.xml`), if present
    let shared_strings = if let Some(ss_bytes) = files.get("xl/sharedStrings.xml") {
        let ss_text = String::from_utf8_lossy(ss_bytes);
        parse_shared_strings(&ss_text, node_name)?
    } else {
        Vec::new()
    };

    // 2. Parse date-formatted cellXfs indices from `xl/styles.xml`, if present
    let date_style_indices = if let Some(st_bytes) = files.get("xl/styles.xml") {
        let st_text = String::from_utf8_lossy(st_bytes);
        parse_date_style_indices(&st_text)
    } else {
        BTreeSet::new()
    };

    // 3. Parse workbook relationships (`xl/_rels/workbook.xml.rels`)
    let mut rel_targets: BTreeMap<String, String> = BTreeMap::new();
    if let Some(rels_bytes) = files.get("xl/_rels/workbook.xml.rels") {
        let rels_text = String::from_utf8_lossy(rels_bytes);
        if let Ok(rels_root) = parse_xml_document(&rels_text) {
            for rel in rels_root.children_local("Relationship") {
                if let (Some(id), Some(target)) = (rel.attr_ci("Id"), rel.attr_ci("Target")) {
                    let clean_target = target.trim_start_matches('/');
                    let full = if clean_target.starts_with("xl/") {
                        clean_target.to_string()
                    } else {
                        format!("xl/{clean_target}")
                    };
                    rel_targets.insert(id.to_string(), full);
                }
            }
        }
    }

    // 4. Parse sheet list from `xl/workbook.xml`
    let mut sheet_targets: Vec<(String, String)> = Vec::new();
    if let Some(wb_bytes) = files.get("xl/workbook.xml") {
        let wb_text = String::from_utf8_lossy(wb_bytes);
        let wb_root =
            parse_xml_document(&wb_text).map_err(|msg| EngineError::NodeExecutionFailed {
                node: node_name.to_string(),
                message: format!("invalid xl/workbook.xml: {msg}"),
            })?;
        if let Some(sheets_node) = wb_root.child_local("sheets") {
            for (idx, sh) in sheets_node.children_local("sheet").enumerate() {
                let name = sh
                    .attr_ci("name")
                    .map(String::from)
                    .unwrap_or_else(|| format!("Sheet{}", idx + 1));
                let rid = sh
                    .attr_ci("r:id")
                    .or_else(|| sh.attr_ci("id"))
                    .unwrap_or("");
                let target = rel_targets
                    .get(rid)
                    .cloned()
                    .unwrap_or_else(|| format!("xl/worksheets/sheet{}.xml", idx + 1));
                sheet_targets.push((name, target));
            }
        }
    }

    if sheet_targets.is_empty() {
        for (idx, path) in files
            .keys()
            .filter(|k| k.starts_with("xl/worksheets/") && k.ends_with(".xml"))
            .enumerate()
        {
            sheet_targets.push((format!("Sheet{}", idx + 1), path.clone()));
        }
    }

    let mut sheets = Vec::with_capacity(sheet_targets.len());
    for (sheet_name, path) in sheet_targets {
        let Some(ws_bytes) = files.get(&path) else {
            continue;
        };
        let ws_text = String::from_utf8_lossy(ws_bytes);
        let rows = parse_worksheet_rows(&ws_text, &shared_strings, &date_style_indices, node_name)?;
        sheets.push(XlsxSheet {
            name: sheet_name,
            rows,
        });
    }

    if sheets.is_empty() {
        return Err(EngineError::NodeExecutionFailed {
            node: node_name.to_string(),
            message: "XLSX workbook contains no readable worksheets".into(),
        });
    }

    Ok(XlsxWorkbook { sheets })
}

fn parse_shared_strings(xml: &str, node_name: &str) -> Result<Vec<String>, EngineError> {
    let root = parse_xml_document(xml).map_err(|msg| EngineError::NodeExecutionFailed {
        node: node_name.to_string(),
        message: format!("invalid xl/sharedStrings.xml: {msg}"),
    })?;
    let mut out = Vec::new();
    for si in root.children_local("si") {
        let mut s = String::new();
        for ch in &si.children {
            if ch.local_name.eq_ignore_ascii_case("t") {
                s.push_str(&ch.all_text());
            } else if ch.local_name.eq_ignore_ascii_case("r") {
                for rch in &ch.children {
                    if rch.local_name.eq_ignore_ascii_case("t") {
                        s.push_str(&rch.all_text());
                    }
                }
            }
        }
        out.push(s);
    }
    Ok(out)
}

fn parse_date_style_indices(xml: &str) -> BTreeSet<usize> {
    let mut date_xfs = BTreeSet::new();
    let Ok(root) = parse_xml_document(xml) else {
        return date_xfs;
    };
    let mut custom_date_fmt_ids: BTreeSet<u32> = BTreeSet::new();
    if let Some(num_fmts) = root.child_local("numFmts") {
        for nf in num_fmts.children_local("numFmt") {
            if let (Some(id_s), Some(code)) = (nf.attr_ci("numFmtId"), nf.attr_ci("formatCode")) {
                if let Ok(id) = id_s.parse::<u32>() {
                    let lower = code.to_ascii_lowercase();
                    if lower.contains("yy") || lower.contains("dd") || lower.contains("mm") {
                        custom_date_fmt_ids.insert(id);
                    }
                }
            }
        }
    }
    if let Some(cell_xfs) = root.child_local("cellXfs") {
        for (idx, xf) in cell_xfs.children_local("xf").enumerate() {
            if let Some(id_s) = xf.attr_ci("numFmtId") {
                if let Ok(id) = id_s.parse::<u32>() {
                    if (14..=22).contains(&id)
                        || (45..=47).contains(&id)
                        || custom_date_fmt_ids.contains(&id)
                    {
                        date_xfs.insert(idx);
                    }
                }
            }
        }
    }
    date_xfs
}

fn parse_worksheet_rows(
    xml: &str,
    shared_strings: &[String],
    date_styles: &BTreeSet<usize>,
    node_name: &str,
) -> Result<Vec<Vec<Value>>, EngineError> {
    let root = parse_xml_document(xml).map_err(|msg| EngineError::NodeExecutionFailed {
        node: node_name.to_string(),
        message: format!("invalid worksheet XML: {msg}"),
    })?;
    let Some(sheet_data) = root.child_local("sheetData") else {
        return Ok(Vec::new());
    };

    let mut rows = Vec::new();
    for row_node in sheet_data.children_local("row") {
        let mut cells_by_col: BTreeMap<usize, Value> = BTreeMap::new();
        let mut next_col = 0usize;
        let mut max_col = 0usize;

        for cell in row_node.children_local("c") {
            let col_idx = cell
                .attr_ci("r")
                .and_then(parse_excel_cell_ref)
                .map(|(c, _)| c)
                .unwrap_or(next_col);
            next_col = col_idx.saturating_add(1);
            if col_idx > max_col {
                max_col = col_idx;
            }

            let cell_type = cell.attr_ci("t").unwrap_or("n");
            let style_idx = cell.attr_ci("s").and_then(|s| s.parse::<usize>().ok());
            let v_text = cell.child_local("v").map(|v| v.all_text());

            let val = match cell_type {
                "s" => {
                    let sidx = v_text
                        .as_deref()
                        .and_then(|s| s.trim().parse::<usize>().ok())
                        .unwrap_or(usize::MAX);
                    Value::String(shared_strings.get(sidx).cloned().unwrap_or_default())
                }
                "inlineStr" => {
                    let txt = cell
                        .child_local("is")
                        .map(XmlNode::all_text)
                        .unwrap_or_default();
                    Value::String(txt)
                }
                "str" | "e" => Value::String(v_text.unwrap_or_default()),
                "b" => {
                    let raw = v_text.unwrap_or_default();
                    let t = raw.trim();
                    Value::Bool(t == "1" || t.eq_ignore_ascii_case("true"))
                }
                _ => {
                    if let Some(raw_num) = v_text {
                        let t = raw_num.trim();
                        if t.is_empty() {
                            Value::Null
                        } else if style_idx.is_some_and(|si| date_styles.contains(&si)) {
                            if let Ok(serial) = t.parse::<f64>() {
                                excel_serial_to_iso(serial)
                                    .map(Value::String)
                                    .unwrap_or_else(|| number_to_value(serial))
                            } else {
                                Value::String(t.to_string())
                            }
                        } else if let Ok(i) = t.parse::<i64>() {
                            Value::from(i)
                        } else if let Ok(f) = t.parse::<f64>() {
                            number_to_value(f)
                        } else {
                            Value::String(t.to_string())
                        }
                    } else {
                        Value::Null
                    }
                }
            };
            cells_by_col.insert(col_idx, val);
        }

        if cells_by_col.is_empty() {
            continue;
        }
        let mut row_vec = vec![Value::Null; max_col.saturating_add(1)];
        for (c_idx, val) in cells_by_col {
            if let Some(slot) = row_vec.get_mut(c_idx) {
                *slot = val;
            }
        }
        rows.push(row_vec);
    }

    Ok(rows)
}

fn is_xlsx_request(node: &WorkflowNode, items: &[Value], src_prop: &str) -> bool {
    let params = &node.parameters;
    let op = params
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("");
    let fmt = params
        .get("fileFormat")
        .or_else(|| params.get("format"))
        .or_else(|| params.get("options").and_then(|o| o.get("fileFormat")))
        .and_then(Value::as_str)
        .unwrap_or("");
    if fmt.eq_ignore_ascii_case("xlsx")
        || matches!(op, "xlsx" | "fromXlsx" | "toXlsx")
        || params.get("sheets").is_some()
        || params.get("sheetNameField").is_some()
    {
        return true;
    }
    if matches!(op, "fromFile" | "read" | "") {
        if let Some(first) = items.first() {
            if let Some(bin) = first.get("binary").and_then(|b| b.get(src_prop)) {
                let mime = bin.get("mimeType").and_then(Value::as_str).unwrap_or("");
                let fname = bin.get("fileName").and_then(Value::as_str).unwrap_or("");
                if mime.contains("spreadsheetml") || fname.to_ascii_lowercase().ends_with(".xlsx") {
                    return true;
                }
            }
        }
    }
    false
}

/// Executes `n8n-nodes-base.spreadsheetFile` and `n8n-nodes-base.extractFromFile`:
/// handles real OOXML `.xlsx` workbooks (multi-sheet, shared strings, typed cells,
/// formula-injection-safe export, 16 MiB zip-bomb cap) as well as CSV / JSON / NDJSON.
pub fn exec_spreadsheet_node(
    node: &WorkflowNode,
    items: &[Value],
    max_items: usize,
) -> Result<NodeExecOutcome, EngineError> {
    let params = &node.parameters;
    let src_prop = params
        .get("binaryPropertyName")
        .or_else(|| params.get("dataPropertyName"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("data");

    if !is_xlsx_request(node, items, src_prop) {
        // Check if CSV export explicitly enabled formula sanitization
        let op = params
            .get("operation")
            .and_then(Value::as_str)
            .unwrap_or("fromFile");
        let is_csv_write =
            node.node_type == "n8n-nodes-base.spreadsheetFile" && matches!(op, "toFile" | "write");
        let sanitize_csv = params
            .get("sanitizeFormulas")
            .or_else(|| {
                params
                    .get("options")
                    .and_then(|o| o.get("sanitizeFormulas"))
            })
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if is_csv_write && sanitize_csv {
            let delimiter = params
                .get("options")
                .and_then(|o| o.get("delimiter"))
                .or_else(|| params.get("delimiter"))
                .and_then(Value::as_str)
                .and_then(|s| s.chars().next())
                .unwrap_or(',');
            let header_row = params
                .get("options")
                .and_then(|o| o.get("headerRow"))
                .or_else(|| params.get("headerRow"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let safe_items: Vec<Value> = items
                .iter()
                .map(|it| match it {
                    Value::Object(map) => {
                        let mut nm = Map::new();
                        for (k, v) in map {
                            let safe_v = match v {
                                Value::String(s) => Value::String(sanitize_spreadsheet_formula(s)),
                                other => other.clone(),
                            };
                            nm.insert(k.clone(), safe_v);
                        }
                        Value::Object(nm)
                    }
                    other => other.clone(),
                })
                .collect();
            let csv_text = stringify_csv(&safe_items, delimiter, header_row);
            let mut m = Map::new();
            m.insert(src_prop.to_string(), Value::String(csv_text));
            return Ok(NodeExecOutcome::single(vec![Value::Object(m)]));
        }
        return exec_csv_node(node, items, max_items);
    }

    let op = params
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("fromFile");
    let header_row = params
        .get("options")
        .and_then(|o| o.get("headerRow"))
        .or_else(|| params.get("headerRow"))
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let is_write = matches!(op, "toFile" | "write" | "toXlsx");

    if is_write {
        let sanitize_formulas = params
            .get("sanitizeFormulas")
            .or_else(|| {
                params
                    .get("options")
                    .and_then(|o| o.get("sanitizeFormulas"))
            })
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let detect_dates = params
            .get("detectDates")
            .or_else(|| params.get("options").and_then(|o| o.get("detectDates")))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let file_name = params
            .get("fileName")
            .or_else(|| params.get("options").and_then(|o| o.get("fileName")))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("spreadsheet.xlsx")
            .to_string();

        let sheets_data: Vec<(String, Vec<Value>)> =
            if let Some(sheets_param) = params.get("sheets").and_then(Value::as_object) {
                let mut out_sheets = Vec::new();
                for (sname, rows_val) in sheets_param {
                    let rows = rows_val.as_array().cloned().unwrap_or_default();
                    out_sheets.push((sname.clone(), rows));
                }
                out_sheets
            } else if let Some(sheet_field) = params
                .get("sheetNameField")
                .or_else(|| params.get("options").and_then(|o| o.get("sheetNameField")))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let mut grouped: BTreeMap<String, Vec<Value>> = BTreeMap::new();
                for item in items {
                    let sname = item
                        .get(sheet_field)
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("Sheet1")
                        .to_string();
                    let mut cleaned = item.as_object().cloned().unwrap_or_default();
                    cleaned.remove(sheet_field);
                    grouped
                        .entry(sname)
                        .or_default()
                        .push(Value::Object(cleaned));
                }
                grouped.into_iter().collect()
            } else {
                let sheet_name = params
                    .get("sheetName")
                    .or_else(|| params.get("options").and_then(|o| o.get("sheetName")))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Sheet1")
                    .to_string();
                vec![(sheet_name, items.to_vec())]
            };

        let sheet_names: Vec<Value> = sheets_data
            .iter()
            .map(|(n, _)| Value::String(n.clone()))
            .collect();
        let total_rows: usize = sheets_data.iter().map(|(_, r)| r.len()).sum();

        let xlsx_bytes = write_xlsx_workbook(
            &sheets_data,
            header_row,
            sanitize_formulas,
            detect_dates,
            &node.name,
        )?;
        let size_bytes = xlsx_bytes.len();
        let bin_entry = make_binary_entry(
            &xlsx_bytes,
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            &file_name,
        );
        let mut bin_map = Map::new();
        bin_map.insert(src_prop.to_string(), bin_entry);

        let mut out_item = Map::new();
        out_item.insert("fileName".to_string(), Value::String(file_name));
        out_item.insert("sheetNames".to_string(), Value::Array(sheet_names));
        out_item.insert("rowCount".to_string(), Value::from(total_rows));
        out_item.insert("sizeBytes".to_string(), Value::from(size_bytes));
        out_item.insert("binary".to_string(), Value::Object(bin_map));

        return Ok(NodeExecOutcome::single(vec![Value::Object(out_item)]));
    }

    // Read `.xlsx` mode
    let target_sheet_name = params
        .get("sheetName")
        .or_else(|| params.get("options").and_then(|o| o.get("sheetName")))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let target_sheet_index = params
        .get("sheetIndex")
        .or_else(|| params.get("options").and_then(|o| o.get("sheetIndex")))
        .and_then(Value::as_u64)
        .map(|n| n as usize);
    let read_all_sheets = params
        .get("readAllSheets")
        .or_else(|| params.get("options").and_then(|o| o.get("readAllSheets")))
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || target_sheet_name == Some("*");

    let mut out = Vec::new();
    for item in items {
        let raw_b64 = item
            .get("binary")
            .and_then(|b| b.get(src_prop))
            .and_then(|e| e.get("data"))
            .and_then(Value::as_str)
            .or_else(|| get_dot_path(item, src_prop).and_then(Value::as_str))
            .or_else(|| item.get("xlsxBase64").and_then(Value::as_str))
            .ok_or_else(|| EngineError::NodeExecutionFailed {
                node: node.name.clone(),
                message: format!("spreadsheetFile XLSX read missing binary property '{src_prop}'"),
            })?;

        let raw_bytes = base64::engine::general_purpose::STANDARD
            .decode(raw_b64.trim())
            .map_err(|e| EngineError::NodeExecutionFailed {
                node: node.name.clone(),
                message: format!("invalid base64 XLSX data: {e}"),
            })?;

        let wb = read_xlsx_workbook(&raw_bytes, &node.name)?;
        let selected_sheets: Vec<&XlsxSheet> = if read_all_sheets {
            wb.sheets.iter().collect()
        } else if let Some(sname) = target_sheet_name {
            let found = wb.sheets.iter().find(|s| s.name == sname).ok_or_else(|| {
                EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: format!("XLSX sheet '{sname}' not found"),
                }
            })?;
            vec![found]
        } else if let Some(sidx) = target_sheet_index {
            let found = wb
                .sheets
                .get(sidx)
                .ok_or_else(|| EngineError::NodeExecutionFailed {
                    node: node.name.clone(),
                    message: format!("XLSX sheet index {sidx} out of range"),
                })?;
            vec![found]
        } else {
            wb.sheets.first().into_iter().collect()
        };

        for sheet in selected_sheets {
            if sheet.rows.is_empty() {
                continue;
            }
            if header_row {
                let headers: Vec<String> = sheet
                    .rows
                    .first()
                    .map(|r| {
                        r.iter()
                            .enumerate()
                            .map(|(ci, v)| {
                                let s = value_to_string(v);
                                if s.is_empty() {
                                    col_index_to_excel(ci)
                                } else {
                                    s
                                }
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                for row in sheet.rows.iter().skip(1) {
                    if row.iter().all(Value::is_null) {
                        continue;
                    }
                    let mut m = Map::new();
                    if read_all_sheets {
                        m.insert("_sheet".to_string(), Value::String(sheet.name.clone()));
                    }
                    for (ci, h) in headers.iter().enumerate() {
                        let cell = row.get(ci).cloned().unwrap_or(Value::Null);
                        m.insert(h.clone(), cell);
                    }
                    out.push(Value::Object(m));
                    if out.len() > max_items {
                        return Err(EngineError::MaxItemsExceeded {
                            max_items,
                            actual_items: out.len(),
                            node: node.name.clone(),
                        });
                    }
                }
            } else {
                for row in &sheet.rows {
                    let mut m = Map::new();
                    if read_all_sheets {
                        m.insert("_sheet".to_string(), Value::String(sheet.name.clone()));
                    }
                    for (ci, cell) in row.iter().enumerate() {
                        m.insert(col_index_to_excel(ci), cell.clone());
                    }
                    out.push(Value::Object(m));
                    if out.len() > max_items {
                        return Err(EngineError::MaxItemsExceeded {
                            max_items,
                            actual_items: out.len(),
                            node: node.name.clone(),
                        });
                    }
                }
            }
        }
    }

    Ok(NodeExecOutcome::single(out))
}
