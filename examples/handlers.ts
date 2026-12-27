// Hand-written custom logic for examples/shop-discount.aks.
//
// The fn module path is relative to the generated server.ts (the
// build out dir) and the build copies nothing: place this file at
// that relative path, e.g. copy it next to dist/server.ts, or
// declare `../handlers.ts#applyDiscount` in the graph instead.
//
// The fn receives only the public projection (secret/pii fields
// never cross), plus ctx { method, path, params, auth: { roles } }.
// Its return value is validated against the declared output type
// and merged over the record before the write; throwing (or
// returning invalid output) answers 502 with no partial write.

type ProductPublic = { id: string; name: string; price: number };
type Ctx = {
  method: string;
  path: string;
  params: { id?: string };
  auth: { roles: string[] };
};

export async function applyDiscount(
  input: ProductPublic,
  ctx: Ctx,
): Promise<ProductPublic> {
  if ("cost" in input) throw new Error("secret field leaked to fn");
  if (ctx.method !== "POST") throw new Error("unexpected method");
  return { ...input, price: Math.round(input.price * 0.9 * 100) / 100 };
}
