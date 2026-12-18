import Alert from "@cloudscape-design/components/alert";
import Box from "@cloudscape-design/components/box";
import HelpPanel from "@cloudscape-design/components/help-panel";
import Link from "@cloudscape-design/components/link";
import Spinner from "@cloudscape-design/components/spinner";
import type { ReactNode } from "react";
import type { Loaded } from "../api/useApi";
import { useHelp } from "../app/context";

/** The "Info" link next to a header: opens the help panel instead of a paragraph on the page. */
export function Info({ title, children }: { title: string; children: ReactNode }) {
  const help = useHelp();
  return (
    <Link variant="info" onFollow={(e) => { e.preventDefault(); help.open(<HelpPanel header={<h2>{title}</h2>}>{children}</HelpPanel>); }}>
      Info
    </Link>
  );
}

/** Spinner while loading, an error box on failure, the content once there. */
export function Await<T>({ q, children }: { q: Loaded<T>; children: (data: T) => ReactNode }) {
  if (q.error && !q.data) return <Alert type="error" header="Could not load">{q.error.message}</Alert>;
  if (!q.data) return <Box textAlign="center" padding="xxl"><Spinner size="large" /></Box>;
  return <>{children(q.data)}</>;
}

export const Empty = ({ title, children }: { title: string; children?: ReactNode }) => (
  <Box textAlign="center" color="inherit" padding="m">
    <b>{title}</b>
    {children && <Box variant="p" color="inherit">{children}</Box>}
  </Box>
);

/** Text filter + pagination labels for useCollection tables. */
export const tableStrings = {
  filteringPlaceholder: "Find",
  pagination: { nextPageLabel: "Next page", previousPageLabel: "Previous page", pageLabel: (n: number) => `Page ${n}` },
};
