import { afterEach, describe, expect, it, vi } from "vitest";
import { getManifests } from "../src/api";
import type { Application, ResourceNode } from "../src/types/argocd";

const app: Application = { metadata: { name: "demo", namespace: "argocd" }, spec: { project: "default" } };
const node = (name: string): ResourceNode => ({
  group: "aquasecurity.github.io",
  kind: "VulnerabilityReport",
  name,
  namespace: "demo",
  uid: name,
  resourceVersion: "1",
});

function stubFetch(status: (name: string) => number) {
  vi.stubGlobal("document", { baseURI: "https://argocd.example/" });
  vi.stubGlobal(
    "fetch",
    vi.fn((href: string) => {
      const name = new URL(href).searchParams.get("resourceName") ?? "";
      const code = status(name);
      const body = code === 200 ? { manifest: JSON.stringify({ metadata: { name } }) } : { message: "nope" };
      return Promise.resolve(new Response(JSON.stringify(body), { status: code }));
    }),
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("getManifests", () => {
  it("skips reports deleted since the tree was read, keeping order", async () => {
    stubFetch((name) => (name === "gone" ? 404 : 200));
    const result = await getManifests(app, [node("a"), node("gone"), node("b")], (raw) => raw);
    expect(result.map((r) => r.node.name)).toEqual(["a", "b"]);
  });

  it("still fails on other errors", async () => {
    stubFetch((name) => (name === "denied" ? 403 : 200));
    await expect(getManifests(app, [node("x"), node("denied")], (raw) => raw)).rejects.toMatchObject({ status: 403 });
  });
});
