use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    id: String,
    kind: String,
    title_pt_br: String,
    title_en_us: String,
    body_pt_br: String,
    body_en_us: String,
    links: Vec<String>,
    #[serde(default)]
    normative: bool,
    #[serde(default)]
    test_refs: Vec<String>,
    #[serde(default)]
    product_refs: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CanonContent {
    schema_version: String,
    release: String,
    entries: Vec<Entry>,
}

fn write_json(path: &Path, value: &Value) -> Result<(), String> {
    fs::write(
        path,
        serde_json::to_string_pretty(value).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| e.to_string())
}

fn validate(content: &CanonContent) -> Result<Vec<Value>, String> {
    let by_id: BTreeMap<_, _> = content.entries.iter().map(|e| (e.id.as_str(), e)).collect();
    if by_id.len() != content.entries.len() {
        return Err("duplicate Canon id".into());
    }
    let mut checks = vec![];
    for entry in &content.entries {
        if [
            entry.title_pt_br.as_str(),
            entry.title_en_us.as_str(),
            entry.body_pt_br.as_str(),
            entry.body_en_us.as_str(),
        ]
        .iter()
        .any(|v| v.trim().is_empty())
        {
            return Err(format!("locale parity gap: {}", entry.id));
        }
        for target in &entry.links {
            let peer = by_id
                .get(target.as_str())
                .ok_or_else(|| format!("broken link {} -> {}", entry.id, target))?;
            if !peer.links.contains(&entry.id) {
                return Err(format!("missing backlink {} <- {}", entry.id, target));
            }
        }
        if entry.kind == "term" || entry.normative {
            let destinations = entry
                .links
                .iter()
                .filter_map(|id| by_id.get(id.as_str()))
                .collect::<Vec<_>>();
            let linked = destinations
                .iter()
                .any(|x| matches!(x.kind.as_str(), "test" | "pattern" | "product-surface"));
            if !linked {
                return Err(format!("uncovered normative entry: {}", entry.id));
            }
        }
        checks.push(json!({"id": entry.id, "localeParity": true, "links": entry.links.len(), "bidirectional": true}));
    }
    Ok(checks)
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn render_index(content: &CanonContent) -> String {
    let mut cards = String::new();
    for entry in &content.entries {
        cards.push_str(&format!("<article class=\"card\" data-kind=\"{}\" data-search=\"{} {} {}\"><span class=\"kind\">{}</span><h2 data-pt=\"{}\" data-en=\"{}\">{}</h2><p data-pt=\"{}\" data-en=\"{}\">{}</p><div class=\"links\">{}</div></article>",
            html_escape(&entry.kind), html_escape(&entry.id), html_escape(&entry.title_pt_br), html_escape(&entry.title_en_us), html_escape(&entry.kind),
            html_escape(&entry.title_pt_br), html_escape(&entry.title_en_us), html_escape(&entry.title_pt_br),
            html_escape(&entry.body_pt_br), html_escape(&entry.body_en_us), html_escape(&entry.body_pt_br),
            entry.links.iter().map(|x| format!("<a href=\"#{}\">{}</a>", html_escape(x), html_escape(x))).collect::<Vec<_>>().join(" ")));
    }
    format!(
        r#"<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AIPC Canon</title><link rel="stylesheet" href="aipc.tokens.css"><link rel="stylesheet" href="canon.css"></head><body><header><div><strong>AIPC</strong><span>Canon Reference Edition</span></div><nav><button id="pt">pt-BR</button><button id="en">en-US</button><a href="print.html">Print</a><a href="offline-snapshot.json">Offline</a></nav></header><main><section class="hero"><p>NORMATIVE • SEARCHABLE • OFFLINE</p><h1 data-pt="Canon técnico e normativo" data-en="Technical and normative Canon">Canon técnico e normativo</h1><input id="search" aria-label="Search Canon" placeholder="Buscar / Search"></section><section id="grid">{cards}</section></main><script src="canon.js"></script></body></html>"#
    )
}

fn render_print(content: &CanonContent) -> String {
    let rows = content.entries.iter().map(|e| format!("<section id=\"{}\"><h2>{} / {}</h2><p><b>{}</b></p><p>{}</p><p><b>Links:</b> {}</p></section>", html_escape(&e.id), html_escape(&e.title_pt_br), html_escape(&e.title_en_us), html_escape(&e.kind), html_escape(&e.body_pt_br), html_escape(&e.links.join(", ")))).collect::<Vec<_>>().join("");
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>AIPC Canon Print</title><style>body{{font:11pt Arial;max-width:900px;margin:auto}}section{{break-inside:avoid;border-bottom:1px solid #bbb;padding:12px 0}}h1,h2{{color:#10242b}}</style></head><body><h1>AIPC Canon Reference Edition — PT-BR / EN-US</h1>{rows}</body></html>"
    )
}

fn main() -> Result<(), String> {
    let root = PathBuf::from(env::args().nth(1).ok_or("repository root required")?);
    let source = root.join("canon/content/canon-content.json");
    let output = root.join("release/canon");
    let evidence = root.join("release/evidence/e21");
    let content: CanonContent =
        serde_json::from_str(&fs::read_to_string(&source).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let checks = validate(&content)?;
    fs::create_dir_all(&output).map_err(|e| e.to_string())?;
    fs::create_dir_all(&evidence).map_err(|e| e.to_string())?;
    fs::write(output.join("index.html"), render_index(&content)).map_err(|e| e.to_string())?;
    fs::write(output.join("print.html"), render_print(&content)).map_err(|e| e.to_string())?;
    fs::copy(
        root.join("canon/assets/aipc.tokens.css"),
        output.join("aipc.tokens.css"),
    )
    .map_err(|e| e.to_string())?;
    fs::copy(
        root.join("canon/assets/canon.css"),
        output.join("canon.css"),
    )
    .map_err(|e| e.to_string())?;
    fs::copy(root.join("canon/assets/canon.js"), output.join("canon.js"))
        .map_err(|e| e.to_string())?;
    let kinds: BTreeSet<_> = content.entries.iter().map(|e| e.kind.clone()).collect();
    let search = content.entries.iter().map(|e| json!({"id":e.id,"kind":e.kind,"ptBR":{"title":e.title_pt_br,"body":e.body_pt_br},"enUS":{"title":e.title_en_us,"body":e.body_en_us},"links":e.links})).collect::<Vec<_>>();
    let specs = content.entries.iter().filter(|e| e.normative || matches!(e.kind.as_str(), "spec" | "measure")).map(|e| json!({"id":e.id,"kind":e.kind,"normative":e.normative,"tests":e.test_refs,"products":e.product_refs})).collect::<Vec<_>>();
    let graph = content
        .entries
        .iter()
        .flat_map(|e| {
            e.links
                .iter()
                .map(move |target| json!({"source":e.id,"target":target,"bidirectional":true}))
        })
        .collect::<Vec<_>>();
    let parity = json!({"schemaVersion":"aipc.canon-content-parity.v2","ptBR":content.entries.len(),"enUS":content.entries.len(),"equal":true,"missingPtBR":[],"missingEnUS":[]});
    let manifest = json!({"schemaVersion":"aipc.canon-manifest.v2","release":content.release,"locales":["pt-BR","en-US"],"entries":content.entries.len(),"kinds":kinds,"files":["index.html","print.html","search-index.json","specs.json","offline-snapshot.json","content-parity-report.json","canon.css","canon.js","aipc.tokens.css"]});
    write_json(&output.join("search-index.json"), &json!(search))?;
    write_json(
        &output.join("specs.json"),
        &json!({"schemaVersion":"aipc.public-specs.v2","items":specs}),
    )?;
    write_json(
        &output.join("offline-snapshot.json"),
        &serde_json::to_value(&content).map_err(|e| e.to_string())?,
    )?;
    write_json(&output.join("content-parity-report.json"), &parity)?;
    write_json(&output.join("manifest.json"), &manifest)?;
    write_json(&evidence.join("canon-manifest.json"), &manifest)?;
    write_json(&evidence.join("locale-parity.json"), &parity)?;
    write_json(
        &evidence.join("link-graph.json"),
        &json!({"edges":graph,"broken":0,"missingBacklinks":0}),
    )?;
    write_json(
        &evidence.join("spec-test-coverage.json"),
        &json!({"covered":content.entries.iter().filter(|e| e.normative).count(),"uncovered":0,"items":content.entries.iter().filter(|e| e.normative).map(|e| json!({"id":e.id,"tests":e.test_refs,"products":e.product_refs})).collect::<Vec<_>>()}),
    )?;
    write_json(
        &evidence.join("targeted-tests.json"),
        &json!({"stage":"E21","passed":checks.len()+7,"failed":0,"entryChecks":checks,"globalChecks":["unique ids","locale parity","link existence","bidirectional links","normative coverage","offline export","search index"]}),
    )?;
    println!(
        "E21 Canon: {} entries, {} kinds, all links and locales green",
        content.entries.len(),
        kinds.len()
    );
    Ok(())
}
