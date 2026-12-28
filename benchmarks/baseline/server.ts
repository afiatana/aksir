// Hand-written baseline: same shop app as examples/shop.aks, no Aksir.
// Written the ordinary way an agent or human would: node:http + SQLite,
// manual validation, manual secret-field exclusion.
import { createServer } from "node:http";
import { DatabaseSync } from "node:sqlite";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";

interface Product { id: string; name: string; price: number; cost?: number }

const db = new DatabaseSync(process.env.AKSIR_DB ?? "baseline.db");
db.exec(`CREATE TABLE IF NOT EXISTS product
         (id TEXT PRIMARY KEY NOT NULL, name TEXT, price REAL, cost REAL)`);

function toPublic(p: Product) {
  return { id: p.id, name: p.name, price: p.price };
}

const server = createServer((req, res) => {
  const send = (code: number, body: unknown, type = "application/json") => {
    res.writeHead(code, { "content-type": type });
    res.end(typeof body === "string" ? body : JSON.stringify(body));
  };
  const url = new URL(req.url ?? "/", "http://localhost");
  if (url.pathname === "/") {
    try {
      return send(200, readFileSync(new URL("./index.html", import.meta.url), "utf8"), "text/html");
    } catch { return send(404, { error: "no ui" }); }
  }
  if (url.pathname !== "/products") return send(404, { error: "not found" });
  if (req.method === "GET") {
    const q = url.searchParams.get("q") ?? "";
    const rawLimit = url.searchParams.get("limit") ?? "50";
    const rawOffset = url.searchParams.get("offset") ?? "0";
    if (![rawLimit, rawOffset].every(x => /^\d+$/.test(x)) || +rawLimit < 1 ||
        !Number.isSafeInteger(+rawOffset) || [...q].length > 100 || q.includes("\0"))
      return send(422, { error: "invalid list parameters" });
    const limit = Math.min(+rawLimit, 500), offset = +rawOffset;
    const where = q ? " WHERE instr(lower(name),lower(?))>0" : "";
    const args = q ? [q] : [];
    const total = db.prepare("SELECT COUNT(*) AS n FROM product" + where).get(...args)?.n;
    const data = db.prepare("SELECT id,name,price FROM product" + where +
      " ORDER BY rowid LIMIT ? OFFSET ?").all(...args,limit,offset);
    return send(200, {data,total,limit,offset});
  }
  if (req.method === "POST") {
    let raw = "";
    req.on("data", c => raw += c);
    req.on("end", () => {
      let body: Partial<Product>;
      try { body = JSON.parse(raw || "{}"); }
      catch { return send(400, { error: "invalid json" }); }
      if (typeof body.name !== "string" || body.name.length < 1 || body.name.length > 120)
        return send(422, { error: "name length must be 1..120" });
      if (typeof body.price !== "number")
        return send(422, { error: "price must be a number" });
      const row: Product = { id: randomUUID(), name: body.name,
                             price: body.price, cost: body.cost };
      db.prepare("INSERT INTO product (id, name, price, cost) VALUES (?, ?, ?, ?)")
        .run(row.id, row.name, row.price, row.cost ?? null);
      return send(201, toPublic(row));
    });
    return;
  }
  return send(405, { error: "method not allowed" });
});

const port = Number(process.env.PORT ?? 8788);
server.listen(port, () => console.log(`baseline shop on :${port}`));
