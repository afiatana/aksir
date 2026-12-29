"""Durable reservations for generated servers calling side-effecting ports."""

LEDGER = """CREATE TABLE IF NOT EXISTS "_aksir_port_keys" (
    key TEXT PRIMARY KEY NOT NULL, fingerprint TEXT, result TEXT,
    reserved_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)"""

# Count decoded bytes as they arrive, including streams without Content-Length.
RESPONSE = r"""
async function readPortResponse(response) {
  const limit = 1024 * 1024;
  if (!response.ok || Number(response.headers.get("content-length")) > limit) {
    await response.body?.cancel();
    throw Error("port response rejected");
  }
  if (!response.body) return "";
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.byteLength;
    if (size > limit) throw Error("port response too large");
    chunks.push(chunk);
  }
  return new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks,size));
}
"""

# A committed pending key survives transport failure, process loss and local
# rollback. Never keep a SQLite transaction open during an HTTP round trip.
RUNTIME = r"""
function reservePort(db,req,actor,op,body,send) {
  const key = req.headers["idempotency-key"];
  if (typeof key !== "string" || !/^[a-zA-Z0-9._:-]{1,128}$/.test(key)) {
    send(422,{error:"Idempotency-Key required (1-128 letters, digits, . _ : -)"});
    return;
  }
  const fields = Object.keys(body).sort().map(k=>[k,body[k]]);
  const caller = actor ? ["user",actor.id,actor.role]
                       : req.aksirRole ? ["role",req.aksirRole] : ["public"];
  const fingerprint = createHash("sha256").update(JSON.stringify([
    op,req.method,req.url,caller,fields
  ])).digest("hex");
  const claim=db.prepare("INSERT INTO _aksir_port_keys(key,fingerprint) VALUES(?,?) ON CONFLICT(key) DO NOTHING");
  if (claim.run(key,fingerprint).changes === 1) return key;
  const prior=db.prepare("SELECT fingerprint,result FROM _aksir_port_keys WHERE key=?").get(key);
  if (!prior || prior.fingerprint !== fingerprint)
    send(409,{error:"Idempotency-Key belongs to a different request"});
  else if (prior.result === null)
    send(409,{error:"Operation pending or outcome unknown. Reconcile before retrying."});
  else {
    const {status,value}=JSON.parse(prior.result);
    send(status,value);
  }
}
function commitPort(db,key,status,write,send) {
  db.exec("BEGIN IMMEDIATE");
  let value;
  try {
    value=write();
    const result=JSON.stringify({status,value});
    const update=db.prepare("UPDATE _aksir_port_keys SET result=? WHERE key=? AND result IS NULL");
    if(update.run(result,key).changes!==1)throw Error("Lost operation reservation");
    db.exec("COMMIT");
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
  return send(status,value);
}
"""
