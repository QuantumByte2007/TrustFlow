import { afterEach, describe, expect, it } from "vitest";
import { scoped, setProject, wsPath } from "./client";

describe("calls go to the selected project", () => {
  afterEach(() => setProject(null));

  it("prefixes project calls and leaves workspace-wide ones alone", () => {
    setProject("goat lab");
    expect(scoped("/api/overview")).toBe("/api/projects/goat%20lab/overview");
    expect(scoped("/api/graph/nodes/k8s%2FPod")).toBe("/api/projects/goat%20lab/graph/nodes/k8s%2FPod");
    for (const url of ["/api/me", "/api/login", "/api/logout", "/api/workspace", "/api/projects",
      "/api/projects/other/overview"]) {
      expect(scoped(url)).toBe(url);
    }
    expect(wsPath("/sessions/s-1/terminal")).toBe("/ws/projects/goat%20lab/sessions/s-1/terminal");
  });

  it("uses the default project's routes when none is selected", () => {
    expect(scoped("/api/overview")).toBe("/api/overview");
    expect(wsPath("/sessions/s-1/terminal")).toBe("/ws/sessions/s-1/terminal");
  });
});
