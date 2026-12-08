import { useSyncExternalStore } from "react";

export type ExternalStore<T> = {
  getSnapshot: () => T;
  setState: (updater: T | ((previous: T) => T)) => void;
  subscribe: (listener: () => void) => () => void;
};

/** Create a lightweight external store compatible with React 19 `useSyncExternalStore`. */
export function createExternalStore<T>(initialState: T): ExternalStore<T> {
  let state = initialState;
  const listeners = new Set<() => void>();

  function getSnapshot(): T {
    return state;
  }

  function setState(updater: T | ((previous: T) => T)): void {
    const next = typeof updater === "function"
      ? (updater as (previous: T) => T)(state)
      : updater;
    if (Object.is(next, state)) {
      return;
    }
    state = next;
    for (const listener of listeners) {
      listener();
    }
  }

  function subscribe(listener: () => void): () => void {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }

  return { getSnapshot, setState, subscribe };
}

/** Subscribe a React component to an external store snapshot or derived slice via `useSyncExternalStore`. */
export function useExternalStore<T>(store: ExternalStore<T>): T;
export function useExternalStore<T, S>(store: ExternalStore<T>, selector: (state: T) => S): S;
export function useExternalStore<T, S = T>(
  store: ExternalStore<T>,
  selector?: (state: T) => S,
): T | S {
  const getSlice = () => {
    const snapshot = store.getSnapshot();
    return selector ? selector(snapshot) : (snapshot as unknown as S);
  };
  return useSyncExternalStore(store.subscribe, getSlice, getSlice);
}
