import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError } from "./client";

export interface Loaded<T> {
  data: T | undefined;
  error: ApiError | undefined;
  loading: boolean;
  reload: () => void;
}

/** GET `url` (null = do not load). `refreshMs` polls; the data is only replaced when it changed. */
export function useApi<T>(url: string | null, refreshMs?: number): Loaded<T> {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<ApiError>();
  const [loading, setLoading] = useState(url !== null);
  const [tick, setTick] = useState(0);
  const last = useRef<string>("");

  useEffect(() => {
    if (url === null) return;
    let live = true;
    setLoading(true);
    api.get<T>(url).then(
      (d) => {
        if (!live) return;
        const key = JSON.stringify(d);
        if (key !== last.current) {
          last.current = key;
          setData(d);
        }
        setError(undefined);
        setLoading(false);
      },
      (e: ApiError) => {
        if (!live) return;
        setError(e);
        setLoading(false);
      },
    );
    return () => {
      live = false;
    };
  }, [url, tick]);

  useEffect(() => {
    if (!refreshMs || url === null) return;
    const id = window.setInterval(() => setTick((t) => t + 1), refreshMs);
    return () => window.clearInterval(id);
  }, [refreshMs, url]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { data, error, loading, reload };
}
