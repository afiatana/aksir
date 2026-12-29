//! `aksir check <file> [--json]` — exit 0 ok, 1 diagnostics, 2 parse/usage.

use std::process::ExitCode;

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--version"] {
        println!("aksir {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let json = args.iter().any(|a| a == "--json");
    let positional: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    if positional.len() != 2 || positional[0] != "check" {
        eprintln!("usage: aksir check <file.aks> [--json]");
        return ExitCode::from(2);
    }
    let source = match std::fs::read_to_string(positional[1]) {
        Ok(s) => s,
        Err(e) => {
            if json {
                println!(
                    "{{\"ok\": false, \"diagnostics\": [{{\"code\": \"AKS-PARSE-001\", \"node\": null, \"rule\": \"{}\", \"repair\": \"fix the .aks source\"}}]}}",
                    json_escape(&e.to_string())
                );
            } else {
                eprintln!("error: {e}");
            }
            return ExitCode::from(2);
        }
    };
    let graph = match aksir::parse(&source) {
        Ok(g) => g,
        Err(e) => {
            if json {
                println!(
                    "{{\"ok\": false, \"diagnostics\": [{{\"code\": \"AKS-PARSE-001\", \"node\": null, \"rule\": \"{}\", \"repair\": \"fix the .aks source\"}}]}}",
                    json_escape(&e.to_string())
                );
            } else {
                eprintln!("error: {e}");
            }
            return ExitCode::from(2);
        }
    };
    let diags = aksir::check(&graph);
    if json {
        let items: Vec<String> = diags
            .iter()
            .map(|d| {
                format!(
                    "{{\"code\": \"{}\", \"node\": \"{}\", \"rule\": \"{}\", \"repair\": \"{}\"}}",
                    d.code,
                    json_escape(&d.node),
                    json_escape(&d.rule),
                    json_escape(d.repair)
                )
            })
            .collect();
        println!(
            "{{\"ok\": {}, \"graph_hash\": \"{}\", \"nodes\": {}, \"diagnostics\": [{}]}}",
            diags.is_empty(),
            graph.hash(),
            graph.nodes.len(),
            items.join(", ")
        );
    } else if diags.is_empty() {
        println!("ok: {} nodes, {}", graph.nodes.len(), graph.hash());
    } else {
        for d in &diags {
            println!("{} {}: {} ({})", d.code, d.node, d.rule, d.repair);
        }
    }
    if diags.is_empty() {
        ExitCode::from(0)
    } else {
        ExitCode::from(1)
    }
}
