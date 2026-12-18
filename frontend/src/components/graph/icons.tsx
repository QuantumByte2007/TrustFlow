// One icon per family of node kinds. Kinds come from the collectors (Kubescape, KubeHound, reviews), so the
// mapping is by family and falls back to a generic icon: a new kind never breaks the graph.

export type Family =
  | "internet" | "workload" | "service" | "identity" | "secret" | "host" | "data" | "gitops" | "cloud" | "other";

const FAMILIES: [Family, RegExp][] = [
  ["internet", /^(external|internet|anonymous)/i],
  ["identity", /(serviceaccount|account|user|group|role|identity|iam|principal|idp)/i],
  ["secret", /(secret|credential|token|configmap|key|certificate)/i],
  ["host", /^(node|host|vm|instance)/i],
  ["data", /(database|db|queue|store|bucket|crownjewel|data|log)/i],
  ["gitops", /(gitops|repo|git|pipeline|argo|flux)/i],
  ["service", /(service|loadbalancer|ingress|gateway|endpoint)/i],
  ["workload", /(pod|deployment|daemonset|statefulset|replicaset|job|cronjob|container|workload)/i],
  ["cloud", /(cloud|aws|azure|gcp|lambda|function)/i],
];

export function family(kind: string): Family {
  for (const [f, re] of FAMILIES) if (re.test(kind)) return f;
  return "other";
}

const P = { fill: "none", stroke: "currentColor", strokeWidth: 1.8, strokeLinecap: "round", strokeLinejoin: "round" } as const;

export function KindIcon({ kind, size = 20 }: { kind: string; size?: number }) {
  const f = family(kind);
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true">
      {f === "internet" && (<><circle cx="12" cy="12" r="9" {...P} /><path d="M3 12h18M12 3c3 3.2 3 14.8 0 18M12 3c-3 3.2-3 14.8 0 18" {...P} /></>)}
      {f === "workload" && (<><path d="M12 2.8 20 7.2v9.6L12 21.2 4 16.8V7.2z" {...P} /><path d="M4 7.2 12 11.6l8-4.4M12 11.6v9.6" {...P} /></>)}
      {f === "service" && (<><circle cx="12" cy="5" r="2.4" {...P} /><circle cx="5" cy="18" r="2.4" {...P} /><circle cx="19" cy="18" r="2.4" {...P} /><path d="M12 7.4v4.2M12 11.6 6.6 16.2M12 11.6l5.4 4.6" {...P} /></>)}
      {f === "identity" && (<><circle cx="12" cy="8" r="3.6" {...P} /><path d="M4.5 20.5c.8-4 3.8-6.2 7.5-6.2s6.7 2.2 7.5 6.2" {...P} /></>)}
      {f === "secret" && (<><circle cx="8" cy="15" r="4.2" {...P} /><path d="m11 12 8.5-8.5M16.5 6.5l2.5 2.5M14 9l2 2" {...P} /></>)}
      {f === "host" && (<><rect x="3.5" y="4" width="17" height="6.5" rx="1.5" {...P} /><rect x="3.5" y="13.5" width="17" height="6.5" rx="1.5" {...P} /><path d="M7 7.2h.01M7 16.8h.01" {...P} strokeWidth={3} /></>)}
      {f === "data" && (<><ellipse cx="12" cy="5.5" rx="7.5" ry="2.8" {...P} /><path d="M4.5 5.5v13c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8v-13M4.5 12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8" {...P} /></>)}
      {f === "gitops" && (<><circle cx="6" cy="5.5" r="2.3" {...P} /><circle cx="6" cy="18.5" r="2.3" {...P} /><circle cx="18" cy="9" r="2.3" {...P} /><path d="M6 7.8v8.4M18 11.3c0 3.5-4 4.2-9.8 5.6" {...P} /></>)}
      {f === "cloud" && (<path d="M7 18.5h10.5a4 4 0 0 0 .6-7.95A6 6 0 0 0 6.6 9.2 4.7 4.7 0 0 0 7 18.5z" {...P} />)}
      {f === "other" && (<><circle cx="12" cy="12" r="8" {...P} /><circle cx="12" cy="12" r="2.5" {...P} /></>)}
    </svg>
  );
}
