import { describe, expect, it } from "vitest";
import { family } from "./icons";
import { NODE_H, NODE_W, place } from "./layout";

describe("node kind families", () => {
  it.each([
    ["External", "internet"], ["Pod", "workload"], ["Deployment", "workload"], ["DaemonSet", "workload"],
    ["ServiceAccount", "identity"], ["IAMRole", "identity"], ["Group", "identity"], ["IdentityProvider", "identity"],
    ["Secret", "secret"], ["Credential", "secret"], ["ConfigMap", "secret"], ["Node", "host"],
    ["Database", "data"], ["Queue", "data"], ["LogStore", "data"], ["CrownJewel", "data"],
    ["GitOpsController", "gitops"], ["Service", "service"],
  ])("%s is %s", (kind, fam) => expect(family(kind)).toBe(fam));

  it("falls back for kinds no collector has produced yet", () => expect(family("Quasar")).toBe("other"));
});

describe("layout", () => {
  const nodes = [{ id: "a", role: "entry" }, { id: "b", role: "pivot" }, { id: "c", role: "jewel" }];
  const edges = [{ source: "a", target: "b" }, { source: "b", target: "c" }];

  it("puts entry points left and crown jewels right", () => {
    const p = place(nodes, edges, "LR");
    expect(p.get("a")!.x).toBeLessThan(p.get("b")!.x);
    expect(p.get("b")!.x).toBeLessThan(p.get("c")!.x);
  });

  it("reads top to bottom for a single path", () => {
    const p = place(nodes, edges, "TB");
    expect(p.get("a")!.y + NODE_H).toBeLessThan(p.get("b")!.y);
    expect(Math.abs(p.get("a")!.x - p.get("c")!.x)).toBeLessThan(NODE_W);
  });

  it("ignores edges to nodes it was not given", () => {
    expect(() => place(nodes, [...edges, { source: "a", target: "zz" }])).not.toThrow();
  });
});
